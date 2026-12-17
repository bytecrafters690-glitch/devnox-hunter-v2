package server

// CISA KEV and EPSS syncers plus the combined threat-intelligence status/sync
// API. Both feeds are public; KEV is a JSON catalog (~1.8k entries) and EPSS is
// a daily gzipped CSV (~400k rows). Data is reference-only and drives the KEV
// and exploitation-probability badges shown on CVE matches.

import (
	"bufio"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	kevFeedURL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	epssFeedURL       = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	intelDefaultEvery = 5 * time.Hour
	intelFeedMaxBytes = 64 << 20
)

var (
	kevSyncMu   sync.Mutex
	kevSyncing  bool
	epssSyncMu  sync.Mutex
	epssSyncing bool
)

func kevSyncInterval() time.Duration {
	return intelInterval("DEVNOX_KEV_SYNC_INTERVAL", nvdDefaultEvery)
}
func epssSyncInterval() time.Duration {
	return intelInterval("DEVNOX_EPSS_SYNC_INTERVAL", nvdDefaultEvery)
}

func (s *Server) runKEVSync(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.syncKEVOnce(ctx); err != nil {
		log.Printf("[kev] initial sync: %v", err)
	}
	t := time.NewTicker(kevSyncInterval())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.syncKEVOnce(ctx); err != nil {
				log.Printf("[kev] sync: %v", err)
			}
		}
	}
}

func (s *Server) runEPSSSync(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.syncEPSSOnce(ctx); err != nil {
		log.Printf("[epss] initial sync: %v", err)
	}
	t := time.NewTicker(epssSyncInterval())
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.syncEPSSOnce(ctx); err != nil {
				log.Printf("[epss] sync: %v", err)
			}
		}
	}
}

// --- KEV ---

type kevCatalog struct {
	CatalogVersion  string `json:"catalogVersion"`
	Count           int    `json:"count"`
	Vulnerabilities []struct {
		CVEID                      string `json:"cveID"`
		VendorProject              string `json:"vendorProject"`
		Product                    string `json:"product"`
		VulnerabilityName          string `json:"vulnerabilityName"`
		DateAdded                  string `json:"dateAdded"`
		ShortDescription           string `json:"shortDescription"`
		RequiredAction             string `json:"requiredAction"`
		DueDate                    string `json:"dueDate"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		Notes                      string `json:"notes"`
	} `json:"vulnerabilities"`
}

func fetchJSONFeed(ctx context.Context, rawURL string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	resp, err := (&http.Client{Timeout: 3 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	dec := json.NewDecoder(io.LimitReader(resp.Body, intelFeedMaxBytes))
	return dec.Decode(dst)
}

func (s *Server) syncKEVOnce(ctx context.Context) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	kevSyncMu.Lock()
	if kevSyncing {
		kevSyncMu.Unlock()
		return errNVDSyncRunning
	}
	kevSyncing = true
	kevSyncMu.Unlock()
	defer func() {
		kevSyncMu.Lock()
		kevSyncing = false
		kevSyncMu.Unlock()
	}()

	_, _ = s.m.pg.ExecContext(ctx, `UPDATE kev_sync SET last_attempt=now() WHERE id=1`)
	fail := func(err error) error {
		_, _ = s.m.pg.ExecContext(context.Background(),
			`UPDATE kev_sync SET last_error=$1 WHERE id=1`, truncateRunes(err.Error(), 500))
		return err
	}
	var cat kevCatalog
	if err := fetchJSONFeed(ctx, kevFeedURL, &cat); err != nil {
		return fail(fmt.Errorf("download KEV: %w", err))
	}
	type row struct {
		cve, vendor, product, name, added, due, ransomware, action, notes, desc string
	}
	rows := make([]row, 0, len(cat.Vulnerabilities))
	seen := map[string]bool{}
	for _, v := range cat.Vulnerabilities {
		cve := validCVEQuery(v.CVEID)
		if cve == "" || seen[cve] {
			continue
		}
		seen[cve] = true
		rows = append(rows, row{
			cve: cve, vendor: v.VendorProject, product: v.Product, name: v.VulnerabilityName,
			added: v.DateAdded, due: v.DueDate, ransomware: v.KnownRansomwareCampaignUse,
			action: v.RequiredAction, notes: v.Notes, desc: v.ShortDescription,
		})
	}
	if len(rows) == 0 {
		return fail(errors.New("KEV catalog returned no rows"))
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM kev_vulnerabilities`); err != nil {
		return fail(err)
	}
	const batch = 400
	for start := 0; start < len(rows); start += batch {
		end := start + batch
		if end > len(rows) {
			end = len(rows)
		}
		var b strings.Builder
		b.WriteString(`INSERT INTO kev_vulnerabilities (cve, vendor_project, product, name,
  date_added, due_date, ransomware, required_action, notes, short_description)
VALUES `)
		args := make([]any, 0, (end-start)*10)
		for i, r := range rows[start:end] {
			if i > 0 {
				b.WriteString(",")
			}
			n := len(args)
			fmt.Fprintf(&b, "($%d,$%d,$%d,$%d,NULLIF($%d,'')::date,NULLIF($%d,'')::date,$%d,$%d,$%d,$%d)",
				n+1, n+2, n+3, n+4, n+5, n+6, n+7, n+8, n+9, n+10)
			args = append(args, r.cve, r.vendor, r.product, r.name, r.added, r.due,
				r.ransomware, r.action, r.notes, r.desc)
		}
		if _, err := tx.ExecContext(ctx, b.String(), args...); err != nil {
			return fail(fmt.Errorf("import KEV: %w", err))
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE kev_sync SET catalog_version=$1, count=$2,
  last_success=now(), last_error='', interval_seconds=$3 WHERE id=1`,
		cat.CatalogVersion, len(rows), int(kevSyncInterval().Seconds()))
	if err != nil {
		return fail(err)
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	log.Printf("[kev] synced %d known-exploited CVEs (catalog %s)", len(rows), cat.CatalogVersion)
	return nil
}

// --- EPSS ---

type epssRow struct {
	cve        string
	score      float64
	percentile float64
}

func fetchEPSS(ctx context.Context) (rows []epssRow, model, scoreDate string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, epssFeedURL, nil)
	if err != nil {
		return nil, "", "", err
	}
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return nil, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	gz, err := gzip.NewReader(io.LimitReader(resp.Body, intelFeedMaxBytes))
	if err != nil {
		return nil, "", "", err
	}
	defer gz.Close()
	br := bufio.NewReaderSize(gz, 1<<20)
	header, err := br.ReadString('\n')
	if err != nil {
		return nil, "", "", fmt.Errorf("read EPSS header: %w", err)
	}
	// #model_version:v2026.06.15,score_date:2026-11-26T12:00:25Z
	header = strings.TrimPrefix(strings.TrimSpace(header), "#")
	for _, part := range strings.Split(header, ",") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "model_version":
			model = kv[1]
		case "score_date":
			scoreDate = kv[1]
		}
	}
	r := csv.NewReader(br)
	r.FieldsPerRecord = -1
	first := true
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			continue
		}
		if first {
			first = false
			if len(rec) >= 3 && strings.EqualFold(strings.TrimSpace(rec[0]), "cve") {
				continue
			}
		}
		if len(rec) < 3 {
			continue
		}
		cve := validCVEQuery(rec[0])
		if cve == "" {
			continue
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(rec[2]), 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rows = append(rows, epssRow{cve: cve, score: score, percentile: pct})
	}
	if len(rows) == 0 {
		return nil, model, scoreDate, errors.New("EPSS feed returned no rows")
	}
	return rows, model, scoreDate, nil
}

func (s *Server) syncEPSSOnce(ctx context.Context) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	epssSyncMu.Lock()
	if epssSyncing {
		epssSyncMu.Unlock()
		return errNVDSyncRunning
	}
	epssSyncing = true
	epssSyncMu.Unlock()
	defer func() {
		epssSyncMu.Lock()
		epssSyncing = false
		epssSyncMu.Unlock()
	}()

	_, _ = s.m.pg.ExecContext(ctx, `UPDATE epss_sync SET last_attempt=now() WHERE id=1`)
	fail := func(err error) error {
		_, _ = s.m.pg.ExecContext(context.Background(),
			`UPDATE epss_sync SET last_error=$1 WHERE id=1`, truncateRunes(err.Error(), 500))
		return err
	}
	rows, model, scoreDate, err := fetchEPSS(ctx)
	if err != nil {
		return fail(fmt.Errorf("download EPSS: %w", err))
	}
	var scoredAt sql.NullTime
	if t, err := time.Parse(time.RFC3339, scoreDate); err == nil {
		scoredAt = sql.NullTime{Time: t, Valid: true}
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `DELETE FROM epss_scores`); err != nil {
		return fail(err)
	}
	const batch = 1000
	for start := 0; start < len(rows); start += batch {
		end := start + batch
		if end > len(rows) {
			end = len(rows)
		}
		var b strings.Builder
		b.WriteString(`INSERT INTO epss_scores (cve, score, percentile, score_date) VALUES `)
		args := make([]any, 0, (end-start)*4)
		for i, r := range rows[start:end] {
			if i > 0 {
				b.WriteString(",")
			}
			n := len(args)
			fmt.Fprintf(&b, "($%d,$%d,$%d,$%d)", n+1, n+2, n+3, n+4)
			args = append(args, r.cve, r.score, r.percentile, scoredAt)
		}
		if _, err := tx.ExecContext(ctx, b.String(), args...); err != nil {
			return fail(fmt.Errorf("import EPSS: %w", err))
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE epss_sync SET model_version=$1, score_date=$2, count=$3,
  last_success=now(), last_error='', interval_seconds=$4 WHERE id=1`,
		model, scoredAt, len(rows), int(epssSyncInterval().Seconds()))
	if err != nil {
		return fail(err)
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	log.Printf("[epss] synced %d scores (model %s)", len(rows), model)
	return nil
}

// --- API ---

func (s *Server) intelStatus(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	ctx := r.Context()
	out := map[string]any{}

	var nvd nvdSyncState
	var nvdErr string
	var nvdAttempt, nvdSuccess sql.NullTime
	var nvdInterval int
	if err := s.m.pg.QueryRowContext(ctx, `SELECT cursor, total, backfill_done, last_attempt,
       last_success, last_error, cves_count, interval_seconds FROM nvd_sync WHERE id=1`).
		Scan(&nvd.Cursor, &nvd.Total, &nvd.BackfillDone, &nvdAttempt, &nvdSuccess, &nvdErr,
			&nvd.CVEsCount, &nvdInterval); err != nil && !errors.Is(err, sql.ErrNoRows) {
		log.Printf("[intel] nvd status: %v", err)
	}
	nvdSyncMu.Lock()
	nvdRunning := nvdSyncing
	nvdSyncMu.Unlock()
	out["nvd"] = map[string]any{
		"running":          nvdRunning,
		"backfill_done":    nvd.BackfillDone,
		"cursor":           nvd.Cursor,
		"total":            nvd.Total,
		"cves_count":       nvd.CVEsCount,
		"last_attempt":     nullTimeString(nvdAttempt),
		"last_success":     nullTimeString(nvdSuccess),
		"last_error":       nvdErr,
		"interval_seconds": nvdInterval,
		"api_key":          nvdAPIKey() != "",
	}

	var kevCount int
	var kevVersion, kevErr string
	var kevAttempt, kevSuccess sql.NullTime
	var kevInterval int
	if err := s.m.pg.QueryRowContext(ctx, `SELECT catalog_version, count, last_attempt, last_success,
       last_error, interval_seconds FROM kev_sync WHERE id=1`).
		Scan(&kevVersion, &kevCount, &kevAttempt, &kevSuccess, &kevErr, &kevInterval); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		log.Printf("[intel] kev status: %v", err)
	}
	kevSyncMu.Lock()
	kevRunning := kevSyncing
	kevSyncMu.Unlock()
	out["kev"] = map[string]any{
		"running": kevRunning, "catalog_version": kevVersion, "count": kevCount,
		"last_attempt": nullTimeString(kevAttempt), "last_success": nullTimeString(kevSuccess),
		"last_error": kevErr, "interval_seconds": kevInterval,
	}

	var epssCount int
	var epssModel, epssErr string
	var epssDate, epssAttempt, epssSuccess sql.NullTime
	var epssInterval int
	if err := s.m.pg.QueryRowContext(ctx, `SELECT model_version, score_date, count, last_attempt,
       last_success, last_error, interval_seconds FROM epss_sync WHERE id=1`).
		Scan(&epssModel, &epssDate, &epssCount, &epssAttempt, &epssSuccess, &epssErr, &epssInterval); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		log.Printf("[intel] epss status: %v", err)
	}
	epssSyncMu.Lock()
	epssRunning := epssSyncing
	epssSyncMu.Unlock()
	out["epss"] = map[string]any{
		"running": epssRunning, "model_version": epssModel, "score_date": nullTimeString(epssDate),
		"count": epssCount, "last_attempt": nullTimeString(epssAttempt),
		"last_success": nullTimeString(epssSuccess), "last_error": epssErr,
		"interval_seconds": epssInterval,
	}

	exploitDBSyncMu.Lock()
	edbRunning := exploitDBSyncing
	exploitDBSyncMu.Unlock()
	edbState, _ := s.exploitDBSyncState(ctx)
	out["exploitdb"] = map[string]any{
		"running": edbRunning, "exploits_count": edbState.ExploitsCount,
		"shellcodes_count": edbState.ShellcodesCount,
		"last_success":     nullTimeString(edbState.LastSuccess),
		"last_error":       edbState.LastError,
		"interval_seconds": int(exploitDBSyncInterval().Seconds()),
	}
	writeJSON(w, 200, out)
}

// intelSyncNow starts the requested feeds in the background. It is an operator
// action; each feed already refuses concurrent runs.
func (s *Server) intelSyncNow(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("target")))
	if target == "" {
		target = "all"
	}
	started := map[string]bool{}
	start := func(name string, running bool, fn func(context.Context) error) {
		if target != "all" && target != name {
			return
		}
		if running {
			return
		}
		started[name] = true
		go func() {
			if err := fn(s.ctx); err != nil {
				log.Printf("[intel] manual %s sync: %v", name, err)
			}
		}()
	}
	nvdSyncMu.Lock()
	nvdRunning := nvdSyncing
	nvdSyncMu.Unlock()
	kevSyncMu.Lock()
	kevRunning := kevSyncing
	kevSyncMu.Unlock()
	epssSyncMu.Lock()
	epssRunning := epssSyncing
	epssSyncMu.Unlock()
	exploitDBSyncMu.Lock()
	edbRunning := exploitDBSyncing
	exploitDBSyncMu.Unlock()

	start("nvd", nvdRunning, s.syncNVDOnce)
	start("kev", kevRunning, s.syncKEVOnce)
	start("epss", epssRunning, s.syncEPSSOnce)
	start("exploitdb", edbRunning, s.syncExploitDBOnce)
	writeJSON(w, 200, map[string]any{"started": started, "target": target,
		"note": "Feeds sync in the background; poll /api/intel/status for progress."})
}
