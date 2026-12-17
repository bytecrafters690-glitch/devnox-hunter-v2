package server

// NVD integration. The syncer uses the real NVD CVE API 2.0
// (https://services.nvd.nist.gov/rest/json/cves/2.0): an initial paginated
// backfill that resumes from a stored cursor, then lastModified-window
// increments. Each record is trimmed to the fields this platform uses
// (description, CVSS, CWE, dates, status) plus the CPE matches that drive
// deterministic version-range matching. Nothing is executed.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/cvekb"
)

const (
	nvdAPIEndpoint    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	nvdPageSize       = 2000
	nvdMaxBody        = 64 << 20
	nvdDefaultEvery   = 5 * time.Hour
	nvdIncrChunk      = 100 * 24 * time.Hour // NVD accepts at most 120 days per window
	nvdImportCVEBatch = 200
	nvdImportCPEBatch = 300
)

var (
	nvdCVEPattern = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)
	nvdSyncMu     sync.Mutex
	nvdSyncing    bool
)

var errNVDSyncRunning = errors.New("an NVD sync is already running")

func nvdAPIKey() string { return strings.TrimSpace(os.Getenv("NVD_API_KEY")) }

func nvdPace() time.Duration {
	if nvdAPIKey() != "" {
		return 700 * time.Millisecond
	}
	return 6 * time.Second
}

func nvdSyncInterval() time.Duration {
	return intelInterval("DEVNOX_NVD_SYNC_INTERVAL", nvdDefaultEvery)
}

// intelInterval reads a duration (or bare hours) with a floor of 15 minutes.
func intelInterval(env string, def time.Duration) time.Duration {
	raw := strings.TrimSpace(os.Getenv(env))
	if raw == "" {
		return def
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		if n, convErr := strconv.Atoi(raw); convErr == nil && n > 0 {
			d = time.Duration(n) * time.Hour
		} else {
			log.Printf("[intel] invalid %s=%q; using %s", env, raw, def)
			return def
		}
	}
	if d < 15*time.Minute {
		return 15 * time.Minute
	}
	return d
}

func (s *Server) runNVDSync(ctx context.Context) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	interval := nvdSyncInterval()
	if err := s.syncNVDOnce(ctx); err != nil && !errors.Is(err, errNVDSyncRunning) {
		log.Printf("[nvd] initial sync: %v", err)
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	log.Printf("[nvd] auto-sync every %s (api key: %v)", interval, nvdAPIKey() != "")
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.syncNVDOnce(ctx); err != nil && !errors.Is(err, errNVDSyncRunning) {
				log.Printf("[nvd] sync: %v", err)
			}
		}
	}
}

type nvdSyncState struct {
	Cursor       int
	Total        int
	BackfillDone bool
	Watermark    sql.NullTime
	LastAttempt  sql.NullTime
	LastSuccess  sql.NullTime
	LastError    string
	CVEsCount    int
}

func (s *Server) nvdState(ctx context.Context) (nvdSyncState, error) {
	var st nvdSyncState
	err := s.m.pg.QueryRowContext(ctx, `SELECT cursor, total, backfill_done, watermark,
       last_attempt, last_success, last_error, cves_count FROM nvd_sync WHERE id=1`).
		Scan(&st.Cursor, &st.Total, &st.BackfillDone, &st.Watermark,
			&st.LastAttempt, &st.LastSuccess, &st.LastError, &st.CVEsCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nvdSyncState{}, nil
	}
	return st, err
}

// syncNVDOnce runs the backfill (until complete) and then a modified-window
// increment. Failures leave the cursor and imported rows intact.
func (s *Server) syncNVDOnce(ctx context.Context) error {
	if s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	nvdSyncMu.Lock()
	if nvdSyncing {
		nvdSyncMu.Unlock()
		return errNVDSyncRunning
	}
	nvdSyncing = true
	nvdSyncMu.Unlock()
	defer func() {
		nvdSyncMu.Lock()
		nvdSyncing = false
		nvdSyncMu.Unlock()
	}()

	_, _ = s.m.pg.ExecContext(ctx, `UPDATE nvd_sync SET last_attempt=now() WHERE id=1`)
	fail := func(err error) error {
		_, _ = s.m.pg.ExecContext(context.Background(),
			`UPDATE nvd_sync SET last_error=$1 WHERE id=1`, truncateRunes(err.Error(), 500))
		return err
	}

	st, err := s.nvdState(ctx)
	if err != nil {
		return fail(fmt.Errorf("read sync state: %w", err))
	}

	// Backfill, resumable page by page.
	if !st.BackfillDone {
		for {
			if err := ctx.Err(); err != nil {
				return fail(fmt.Errorf("backfill paused: %w", err))
			}
			page, total, err := s.fetchNVDPage(ctx, url.Values{
				"startIndex":     {strconv.Itoa(st.Cursor)},
				"resultsPerPage": {strconv.Itoa(nvdPageSize)},
			})
			if err != nil {
				return fail(fmt.Errorf("backfill at %d: %w", st.Cursor, err))
			}
			if total > 0 {
				st.Total = total
			}
			if len(page) == 0 {
				st.BackfillDone = true
			} else {
				if err := s.importNVDPage(ctx, page); err != nil {
					return fail(fmt.Errorf("import at %d: %w", st.Cursor, err))
				}
				st.Cursor += len(page)
				if st.Cursor >= st.Total {
					st.BackfillDone = true
				}
			}
			_, err = s.m.pg.ExecContext(ctx, `UPDATE nvd_sync SET cursor=$1, total=$2, backfill_done=$3 WHERE id=1`,
				st.Cursor, st.Total, st.BackfillDone)
			if err != nil {
				return fail(fmt.Errorf("record backfill cursor: %w", err))
			}
			if st.BackfillDone {
				log.Printf("[nvd] backfill complete: %d CVEs", st.Cursor)
				break
			}
			if sleepCtx(ctx, nvdPace()) {
				return fail(errors.New("backfill interrupted"))
			}
		}
	}

	// Incremental window: from the stored watermark (or the last six hours on a
	// fresh install) up to now, split under NVD's 120-day limit.
	now := time.Now().UTC()
	from := now.Add(-6 * time.Hour)
	if st.Watermark.Valid {
		from = st.Watermark.Time.UTC().Add(-1 * time.Hour)
	}
	for from.Before(now) {
		to := from.Add(nvdIncrChunk)
		if to.After(now) {
			to = now
		}
		start := 0
		for {
			page, total, err := s.fetchNVDPage(ctx, url.Values{
				"startIndex":       {strconv.Itoa(start)},
				"resultsPerPage":   {strconv.Itoa(nvdPageSize)},
				"lastModStartDate": {nvdTime(from)},
				"lastModEndDate":   {nvdTime(to)},
			})
			if err != nil {
				return fail(fmt.Errorf("increment %s..%s: %w", nvdTime(from), nvdTime(to), err))
			}
			if len(page) > 0 {
				if err := s.importNVDPage(ctx, page); err != nil {
					return fail(fmt.Errorf("increment import: %w", err))
				}
				start += len(page)
			}
			if len(page) == 0 || start >= total {
				break
			}
			if sleepCtx(ctx, nvdPace()) {
				return fail(errors.New("increment interrupted"))
			}
		}
		from = to
	}

	var count int
	if err := s.m.pg.QueryRowContext(ctx, `SELECT count(*) FROM nvd_cves`).Scan(&count); err != nil {
		return fail(fmt.Errorf("count CVEs: %w", err))
	}
	_, err = s.m.pg.ExecContext(ctx, `UPDATE nvd_sync SET watermark=$1, last_success=now(),
       last_error='', interval_seconds=$2, cves_count=$3 WHERE id=1`,
		now, int(nvdSyncInterval().Seconds()), count)
	if err != nil {
		return fail(fmt.Errorf("record sync state: %w", err))
	}
	return nil
}

func nvdTime(t time.Time) string { return t.Format("2006-01-02T15:04:05.000-07:00") }

type nvdMetric struct {
	Type     string `json:"type"`
	CvssData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // v2 places severity here
}

type nvdCpeMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	CpeMatch []nvdCpeMatch `json:"cpeMatch"`
	Children []nvdNode     `json:"children"`
}

type nvdConfiguration struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdRawCVE struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V31 []nvdMetric `json:"cvssMetricV31"`
		V30 []nvdMetric `json:"cvssMetricV30"`
		V40 []nvdMetric `json:"cvssMetricV40"`
		V2  []nvdMetric `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	Configurations []nvdConfiguration `json:"configurations"`
	References     []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type nvdFetchResult struct {
	Vulnerabilities []struct {
		CVE nvdRawCVE `json:"cve"`
	} `json:"vulnerabilities"`
	TotalResults int `json:"totalResults"`
}

func (s *Server) fetchNVDPage(ctx context.Context, params url.Values) ([]nvdRawCVE, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, nvdAPIEndpoint+"?"+params.Encode(), nil)
	if err != nil {
		return nil, 0, err
	}
	if key := nvdAPIKey(); key != "" {
		req.Header.Set("apiKey", key)
	}
	client := &http.Client{Timeout: 3 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, 0, fmt.Errorf("NVD HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out nvdFetchResult
	dec := json.NewDecoder(io.LimitReader(resp.Body, nvdMaxBody))
	if err := dec.Decode(&out); err != nil {
		return nil, 0, fmt.Errorf("decode NVD response: %w", err)
	}
	cves := make([]nvdRawCVE, 0, len(out.Vulnerabilities))
	for _, v := range out.Vulnerabilities {
		cves = append(cves, v.CVE)
	}
	return cves, out.TotalResults, nil
}

type nvdRow struct {
	cve          string
	description  string
	score        sql.NullFloat64
	severity     string
	vector       string
	version      string
	v4Score      sql.NullFloat64
	v4Severity   string
	cwe          []string
	published    sql.NullTime
	lastModified sql.NullTime
	status       string
	references   int
	cpes         []nvdCPERow
}

type nvdCPERow struct {
	part, vendor, product, version         string
	startIncl, startExcl, endIncl, endExcl string
	vulnerable                             bool
}

func nvdParseTime(v string) sql.NullTime {
	v = strings.TrimSpace(v)
	if v == "" {
		return sql.NullTime{}
	}
	if t, err := time.Parse(time.RFC3339, v); err == nil {
		return sql.NullTime{Time: t, Valid: true}
	}
	return sql.NullTime{}
}

func nvdPickMetric(c *nvdRawCVE) (score sql.NullFloat64, severity, vector, version string) {
	pick := func(list []nvdMetric) bool {
		if len(list) == 0 {
			return false
		}
		m := list[0]
		score = sql.NullFloat64{Float64: m.CvssData.BaseScore, Valid: m.CvssData.BaseScore > 0}
		severity = strings.ToUpper(firstNonEmptyString(m.CvssData.BaseSeverity, m.BaseSeverity))
		vector = m.CvssData.VectorString
		version = m.CvssData.Version
		return true
	}
	if pick(c.Metrics.V31) || pick(c.Metrics.V30) || pick(c.Metrics.V40) || pick(c.Metrics.V2) {
		return
	}
	return
}

func nvdCWE(c *nvdRawCVE) []string {
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			v := strings.TrimSpace(d.Value)
			if !strings.HasPrefix(v, "CWE-") || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// nvdParseCPE splits a CPE 2.3 string: cpe:2.3:part:vendor:product:version:...
func nvdParseCPE(criteria string) (part, vendor, product, version string, ok bool) {
	if !strings.HasPrefix(criteria, "cpe:2.3:") {
		return "", "", "", "", false
	}
	f := strings.Split(criteria, ":")
	if len(f) < 6 {
		return "", "", "", "", false
	}
	clean := func(s string) string {
		s = strings.ReplaceAll(s, `\:`, ":")
		s = strings.ReplaceAll(s, `\\`, `\`)
		if s == "*" || s == "-" {
			return ""
		}
		return strings.ToLower(s)
	}
	return clean(f[2]), clean(f[3]), clean(f[4]), clean(f[5]), true
}

func nvdCollectCPEs(node nvdNode, out *[]nvdCPERow) {
	for _, m := range node.CpeMatch {
		if !m.Vulnerable {
			continue
		}
		part, vendor, product, version, ok := nvdParseCPE(m.Criteria)
		if !ok || product == "" {
			continue
		}
		*out = append(*out, nvdCPERow{
			part: part, vendor: vendor, product: product, version: version,
			startIncl: m.VersionStartIncluding, startExcl: m.VersionStartExcluding,
			endIncl: m.VersionEndIncluding, endExcl: m.VersionEndExcluding,
			vulnerable: true,
		})
	}
	for _, child := range node.Children {
		nvdCollectCPEs(child, out)
	}
}

func nvdToRow(c nvdRawCVE) (nvdRow, bool) {
	id := strings.ToUpper(strings.TrimSpace(c.ID))
	if !nvdCVEPattern.MatchString(id) || nvdCVEPattern.FindString(id) != id {
		return nvdRow{}, false
	}
	r := nvdRow{
		cve:          id,
		status:       strings.TrimSpace(c.VulnStatus),
		published:    nvdParseTime(c.Published),
		lastModified: nvdParseTime(c.LastModified),
		cwe:          nvdCWE(&c),
		references:   len(c.References),
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			r.description = truncateRunes(strings.TrimSpace(d.Value), 4000)
			break
		}
	}
	r.score, r.severity, r.vector, r.version = nvdPickMetric(&c)
	if len(c.Metrics.V40) > 0 {
		m := c.Metrics.V40[0]
		r.v4Score = sql.NullFloat64{Float64: m.CvssData.BaseScore, Valid: m.CvssData.BaseScore > 0}
		r.v4Severity = strings.ToUpper(m.CvssData.BaseSeverity)
	}
	for _, cfg := range c.Configurations {
		for _, n := range cfg.Nodes {
			nvdCollectCPEs(n, &r.cpes)
		}
	}
	return r, true
}

func (s *Server) importNVDPage(ctx context.Context, cves []nvdRawCVE) error {
	rows := make([]nvdRow, 0, len(cves))
	ids := make([]string, 0, len(cves))
	seen := map[string]bool{}
	for _, c := range cves {
		r, ok := nvdToRow(c)
		if !ok || seen[r.cve] {
			continue
		}
		seen[r.cve] = true
		rows = append(rows, r)
		ids = append(ids, r.cve)
	}
	if len(rows) == 0 {
		return nil
	}
	tx, err := s.m.pg.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	for start := 0; start < len(rows); start += nvdImportCVEBatch {
		end := start + nvdImportCVEBatch
		if end > len(rows) {
			end = len(rows)
		}
		var b strings.Builder
		b.WriteString(`INSERT INTO nvd_cves (cve, description, cvss_score, cvss_severity, cvss_vector,
  cvss_version, cvss_v4_score, cvss_v4_severity, cwe, published, last_modified, vuln_status,
  references_count, updated_at) VALUES `)
		args := make([]any, 0, (end-start)*14)
		for i, r := range rows[start:end] {
			if i > 0 {
				b.WriteString(",")
			}
			n := len(args)
			fmt.Fprintf(&b, "($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d::text[],$%d,$%d,$%d,$%d,now())",
				n+1, n+2, n+3, n+4, n+5, n+6, n+7, n+8, n+9, n+10, n+11, n+12, n+13)
			args = append(args, r.cve, r.description, r.score, r.severity, r.vector,
				r.version, r.v4Score, r.v4Severity, r.cwe, r.published, r.lastModified, r.status, r.references)
		}
		b.WriteString(` ON CONFLICT (cve) DO UPDATE SET description=excluded.description,
  cvss_score=excluded.cvss_score, cvss_severity=excluded.cvss_severity, cvss_vector=excluded.cvss_vector,
  cvss_version=excluded.cvss_version, cvss_v4_score=excluded.cvss_v4_score,
  cvss_v4_severity=excluded.cvss_v4_severity, cwe=excluded.cwe, published=excluded.published,
  last_modified=excluded.last_modified, vuln_status=excluded.vuln_status,
  references_count=excluded.references_count, updated_at=now()`)
		if _, err := tx.ExecContext(ctx, b.String(), args...); err != nil {
			return err
		}
	}

	if _, err := tx.ExecContext(ctx, `DELETE FROM nvd_cve_cpes WHERE cve = ANY($1::text[])`, ids); err != nil {
		return err
	}
	type cpeParam struct {
		cve string
		row nvdCPERow
	}
	var cpes []cpeParam
	for _, r := range rows {
		for _, c := range r.cpes {
			cpes = append(cpes, cpeParam{cve: r.cve, row: c})
		}
	}
	for start := 0; start < len(cpes); start += nvdImportCPEBatch {
		end := start + nvdImportCPEBatch
		if end > len(cpes) {
			end = len(cpes)
		}
		var b strings.Builder
		b.WriteString(`INSERT INTO nvd_cve_cpes (cve, part, vendor, product, version,
  version_start_incl, version_start_excl, version_end_incl, version_end_excl, vulnerable)
VALUES `)
		args := make([]any, 0, (end-start)*10)
		for i, p := range cpes[start:end] {
			if i > 0 {
				b.WriteString(",")
			}
			n := len(args)
			fmt.Fprintf(&b, "($%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d,$%d)",
				n+1, n+2, n+3, n+4, n+5, n+6, n+7, n+8, n+9, n+10)
			args = append(args, p.cve, p.row.part, p.row.vendor, p.row.product, p.row.version,
				p.row.startIncl, p.row.startExcl, p.row.endIncl, p.row.endExcl, p.row.vulnerable)
		}
		b.WriteString(` ON CONFLICT DO NOTHING`)
		if _, err := tx.ExecContext(ctx, b.String(), args...); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// --- NVD API ---

type nvdCVEView struct {
	CVE          string    `json:"cve"`
	Description  string    `json:"description"`
	Score        *float64  `json:"cvss,omitempty"`
	Severity     string    `json:"severity,omitempty"`
	Vector       string    `json:"vector,omitempty"`
	CVSSVersion  string    `json:"cvss_version,omitempty"`
	CVSSv4       *float64  `json:"cvss_v4,omitempty"`
	CVSSv4Sev    string    `json:"cvss_v4_severity,omitempty"`
	CWE          []string  `json:"cwe,omitempty"`
	Published    string    `json:"published,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	VulnStatus   string    `json:"vuln_status,omitempty"`
	KEV          *kevInfo  `json:"kev,omitempty"`
	EPSS         *epssInfo `json:"epss,omitempty"`
	Exploits     int       `json:"exploits"`
}

const nvdSelectJoin = `SELECT n.cve, n.description, n.cvss_score, n.cvss_severity, n.cvss_vector,
       n.cvss_version, n.cvss_v4_score, n.cvss_v4_severity, array_to_string(n.cwe, ','),
       n.published, n.last_modified, n.vuln_status,
       k.cve IS NOT NULL, k.vendor_project, k.product, k.name, k.date_added, k.due_date, k.ransomware,
       e.score, e.percentile,
       (SELECT count(*) FROM exploitdb_entries x WHERE x.cve_ids @> ARRAY[n.cve]::text[])
FROM nvd_cves n
LEFT JOIN kev_vulnerabilities k ON k.cve = n.cve
LEFT JOIN epss_scores e ON e.cve = n.cve`

func scanNVDView(scan func(dest ...any) error) (nvdCVEView, error) {
	var v nvdCVEView
	var score, v4 sql.NullFloat64
	var cwe string
	var published, modified sql.NullTime
	var kevSet bool
	var kevVendor, kevProduct, kevName, kevRansomware sql.NullString
	var kevAdded, kevDue sql.NullTime
	var epssScore, epssPct sql.NullFloat64
	err := scan(&v.CVE, &v.Description, &score, &v.Severity, &v.Vector, &v.CVSSVersion,
		&v4, &v.CVSSv4Sev, &cwe, &published, &modified, &v.VulnStatus,
		&kevSet, &kevVendor, &kevProduct, &kevName, &kevAdded, &kevDue, &kevRansomware,
		&epssScore, &epssPct, &v.Exploits)
	if err != nil {
		return v, err
	}
	if score.Valid {
		v.Score = &score.Float64
	}
	if v4.Valid {
		v.CVSSv4 = &v4.Float64
	}
	for _, part := range strings.Split(cwe, ",") {
		if part = strings.TrimSpace(part); part != "" {
			v.CWE = append(v.CWE, part)
		}
	}
	v.Published = nullTimeString(published)
	v.LastModified = nullTimeString(modified)
	if kevSet {
		v.KEV = &kevInfo{
			Vendor: kevVendor.String, Product: kevProduct.String, Name: kevName.String,
			DateAdded: dateString(kevAdded), DueDate: dateString(kevDue), Ransomware: kevRansomware.String,
		}
	}
	if epssScore.Valid {
		v.EPSS = &epssInfo{Score: epssScore.Float64, Percentile: epssPct.Float64}
	}
	return v, nil
}

func dateString(t sql.NullTime) string {
	if !t.Valid {
		return ""
	}
	return t.Time.UTC().Format("2006-01-02")
}

func (s *Server) nvdList(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	q := r.URL.Query()
	cve := validCVEQuery(q.Get("cve"))
	if strings.TrimSpace(q.Get("cve")) != "" && cve == "" {
		writeErr(w, 400, "cve must look like CVE-YYYY-NNNN")
		return
	}
	search := strings.TrimSpace(q.Get("q"))
	if len(search) > 200 {
		search = search[:200]
	}
	severity := strings.TrimSpace(q.Get("severity"))
	kevOnly := q.Get("kev") == "1" || strings.EqualFold(q.Get("kev"), "true")
	limit := 50
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 {
		limit = n
	}
	if limit > 200 {
		limit = 200
	}
	offset := 0
	if n, err := strconv.Atoi(q.Get("offset")); err == nil && n > 0 {
		offset = n
	}
	rows, err := s.m.pg.QueryContext(r.Context(), nvdSelectJoin+`
WHERE ($1='' OR n.cve=$1)
  AND ($2='' OR to_tsvector('simple', n.description) @@ websearch_to_tsquery('simple', $2))
  AND ($3='' OR n.cvss_severity ILIKE $3)
  AND (NOT $4 OR k.cve IS NOT NULL)
ORDER BY (k.cve IS NOT NULL) DESC, coalesce(n.cvss_score,0) DESC, n.last_modified DESC NULLS LAST
LIMIT $5 OFFSET $6`, cve, search, severity, kevOnly, limit, offset)
	if err != nil {
		log.Printf("[nvd] list: %v", err)
		writeErr(w, 500, "NVD index unavailable")
		return
	}
	defer rows.Close()
	out := make([]nvdCVEView, 0, limit)
	for rows.Next() {
		v, err := scanNVDView(rows.Scan)
		if err != nil {
			log.Printf("[nvd] list scan: %v", err)
			writeErr(w, 500, "NVD index unavailable")
			return
		}
		out = append(out, v)
	}
	writeJSON(w, 200, map[string]any{"count": len(out), "limit": limit, "offset": offset, "entries": out})
}

func (s *Server) nvdEntry(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	cve := validCVEQuery(r.PathValue("cve"))
	if cve == "" {
		writeErr(w, 400, "cve must look like CVE-YYYY-NNNN")
		return
	}
	get := func() (nvdCVEView, error) {
		return scanNVDView(s.m.pg.QueryRowContext(r.Context(), nvdSelectJoin+` WHERE n.cve=$1`, cve).Scan)
	}
	v, err := get()
	if errors.Is(err, sql.ErrNoRows) {
		// Real NVD API lookup on a cache miss; the record is stored for next time.
		cves, _, fetchErr := s.fetchNVDPage(r.Context(), url.Values{"cveId": {cve}})
		if fetchErr != nil {
			writeErr(w, 502, "NVD lookup failed: "+fetchErr.Error())
			return
		}
		if len(cves) > 0 {
			if impErr := s.importNVDPage(r.Context(), cves); impErr != nil {
				log.Printf("[nvd] cache %s: %v", cve, impErr)
			}
			v, err = get()
		} else {
			err = sql.ErrNoRows
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "CVE not found in NVD")
		return
	}
	if err != nil {
		writeErr(w, 500, "NVD index unavailable")
		return
	}
	payload := map[string]any{"cve": v}
	if refs := s.exploitRefsByCVE(r.Context(), []string{cve}, 10); len(refs) > 0 {
		payload["exploit_refs"] = refs
	}
	if corpus, cerr := cvekb.Load(); cerr == nil {
		for _, e := range corpus.Entries {
			if strings.EqualFold(e.CVE, cve) {
				payload["curated"] = e
				break
			}
		}
	}
	writeJSON(w, 200, payload)
}

// --- shared intel types ---

type kevInfo struct {
	Vendor     string `json:"vendor,omitempty"`
	Product    string `json:"product,omitempty"`
	Name       string `json:"name,omitempty"`
	DateAdded  string `json:"date_added,omitempty"`
	DueDate    string `json:"due_date,omitempty"`
	Ransomware string `json:"ransomware,omitempty"`
}

type epssInfo struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date,omitempty"`
}

type cveIntel struct {
	CVE          string    `json:"cve"`
	Description  string    `json:"description,omitempty"`
	CVSS         *float64  `json:"cvss,omitempty"`
	Severity     string    `json:"severity,omitempty"`
	Vector       string    `json:"vector,omitempty"`
	CVSSVersion  string    `json:"cvss_version,omitempty"`
	CVSSv4       *float64  `json:"cvss_v4,omitempty"`
	CWE          []string  `json:"cwe,omitempty"`
	Published    string    `json:"published,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	VulnStatus   string    `json:"vuln_status,omitempty"`
	KEV          *kevInfo  `json:"kev,omitempty"`
	EPSS         *epssInfo `json:"epss,omitempty"`
	Exploits     int       `json:"exploits"`
}

// loadCVIntel reads NVD/KEV/EPSS/Exploit-DB intel for up to 200 CVEs in one
// round trip. Missing sources are simply absent, never zeros posing as facts.
func (s *Server) loadCVIntel(ctx context.Context, cves []string) map[string]cveIntel {
	out := map[string]cveIntel{}
	if s.m == nil || s.m.pg == nil || len(cves) == 0 {
		return out
	}
	uniq := make([]string, 0, len(cves))
	seen := map[string]bool{}
	for _, c := range cves {
		c = strings.ToUpper(strings.TrimSpace(c))
		if c == "" || seen[c] || !nvdCVEPattern.MatchString(c) {
			continue
		}
		seen[c] = true
		uniq = append(uniq, c)
		if len(uniq) >= 200 {
			break
		}
	}
	if len(uniq) == 0 {
		return out
	}
	rows, err := s.m.pg.QueryContext(ctx, `
WITH ids AS (SELECT unnest($1::text[]) AS cve)
SELECT i.cve, n.description, n.cvss_score, n.cvss_severity, n.cvss_vector, n.cvss_version,
       n.cvss_v4_score, array_to_string(n.cwe, ','), n.published, n.last_modified, n.vuln_status,
       k.cve IS NOT NULL, k.vendor_project, k.product, k.name, k.date_added, k.due_date, k.ransomware,
       e.score, e.percentile,
       (SELECT count(*) FROM exploitdb_entries x WHERE x.cve_ids @> ARRAY[i.cve]::text[])
FROM ids i
LEFT JOIN nvd_cves n ON n.cve = i.cve
LEFT JOIN kev_vulnerabilities k ON k.cve = i.cve
LEFT JOIN epss_scores e ON e.cve = i.cve`, uniq)
	if err != nil {
		log.Printf("[intel] load: %v", err)
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var in cveIntel
		var desc, sev, vec, ver, cwe, status sql.NullString
		var score, v4, epssScore, epssPct sql.NullFloat64
		var published, modified, kevAdded, kevDue sql.NullTime
		var kevSet bool
		var kv, kp, kn, kr sql.NullString
		if err := rows.Scan(&in.CVE, &desc, &score, &sev, &vec, &ver, &v4, &cwe,
			&published, &modified, &status,
			&kevSet, &kv, &kp, &kn, &kevAdded, &kevDue, &kr,
			&epssScore, &epssPct, &in.Exploits); err != nil {
			log.Printf("[intel] scan: %v", err)
			return out
		}
		in.Description = desc.String
		if score.Valid {
			in.CVSS = &score.Float64
		}
		in.Severity, in.Vector, in.CVSSVersion = sev.String, vec.String, ver.String
		if v4.Valid {
			in.CVSSv4 = &v4.Float64
		}
		for _, part := range strings.Split(cwe.String, ",") {
			if part = strings.TrimSpace(part); part != "" {
				in.CWE = append(in.CWE, part)
			}
		}
		in.Published = nullTimeString(published)
		in.LastModified = nullTimeString(modified)
		in.VulnStatus = status.String
		if kevSet {
			in.KEV = &kevInfo{Vendor: kv.String, Product: kp.String, Name: kn.String,
				DateAdded: dateString(kevAdded), DueDate: dateString(kevDue), Ransomware: kr.String}
		}
		if epssScore.Valid {
			in.EPSS = &epssInfo{Score: epssScore.Float64, Percentile: epssPct.Float64}
		}
		out[in.CVE] = in
	}
	return out
}

// attachIntel adds a cve -> intel map to a payload.
func (s *Server) attachIntel(ctx context.Context, payload map[string]any, cves []string) {
	if intel := s.loadCVIntel(ctx, cves); len(intel) > 0 {
		payload["intel"] = intel
	}
}
