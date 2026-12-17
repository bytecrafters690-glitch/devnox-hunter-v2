package server

// Deterministic Tier-1 reconnaissance endpoint. The pipeline (recon package)
// runs the installed recon binaries against the task's DECLARED scope only —
// domains come from task_scope rows, never from request input — and persists
// results into the asset store. It emits no findings: nuclei matches and all
// other output are observations that downstream verification must confirm.

import (
	"context"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/recon"
)

// reconRuns guards one in-flight pipeline per task so duplicate POSTs are
// rejected instead of stampeding the target.
var reconRuns = struct {
	sync.Mutex
	run map[int64]bool
}{run: map[int64]bool{}}

func (s *Server) runTaskRecon(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 503, "database not available")
		return
	}

	// Task row: exploration id (activity sink) + owner (proxy/policy scoping).
	var expID int64
	var ownerID *int64
	err = pg.QueryRowContext(r.Context(),
		`SELECT exploration_id, owner_user_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`,
		taskID).Scan(&expID, &ownerID)
	if err != nil {
		writeErr(w, 404, "task not found")
		return
	}

	// Declared scope only: root_domain + subdomain rows. This is the gate —
	// request input can never widen it.
	scope, err := pg.Assets().ListTaskScope(taskID)
	if err != nil {
		writeErr(w, 500, "scope lookup failed")
		return
	}
	domains := map[string]bool{}
	var ordered []string
	for _, ts := range scope {
		if ts.Kind != "root_domain" && ts.Kind != "subdomain" {
			continue
		}
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ts.Domain)), ".")
		if d == "" || domains[d] {
			continue
		}
		domains[d] = true
		ordered = append(ordered, d)
	}
	if len(ordered) == 0 {
		writeErr(w, 400, "task has no declared root_domain/subdomain scope; add scope before running recon")
		return
	}

	reconRuns.Lock()
	if reconRuns.run[taskID] {
		reconRuns.Unlock()
		writeErr(w, 409, "a recon pipeline is already running for this task")
		return
	}
	reconRuns.run[taskID] = true
	reconRuns.Unlock()

	store := pg.Exploration(expID)
	emit := func(summary string) {
		if _, err := store.AppendActivity(db.Activity{
			Worker: "recon", Kind: "text", Summary: summary,
		}); err != nil {
			log.Printf("[recon] task %d activity emit failed: %v", taskID, err)
		}
	}
	emit("recon pipeline started on " + strconv.Itoa(len(ordered)) + " in-scope domain(s)")

	proxy := s.m.ProxyAddrForOwner(ownerID)
	go func() {
		defer func() {
			reconRuns.Lock()
			reconRuns.run[taskID] = false
			reconRuns.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		s.runReconPipeline(ctx, taskID, ordered, proxy, s.m.ProxyCACert(), emit)
	}()

	writeJSON(w, 202, map[string]any{
		"task_id": taskID, "status": "started", "domains": ordered,
		"note": "pipeline runs asynchronously; results land in the asset store and activity feed",
	})
}

// maybeAutoRecon launches the deterministic recon pipeline once per task when
// it enters the running state and has declared scope. It is the Tier-1 seed
// the planner builds on; LLM agents never perform raw enumeration themselves.
// Disable with ARTEX_RECON_AUTOSTART=0.
func (s *Server) maybeAutoRecon(t *Task) {
	if t == nil || os.Getenv("ARTEX_RECON_AUTOSTART") == "0" {
		return
	}
	pg := s.m.PG()
	if pg == nil || t.ExpID <= 0 {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return
	}
	scope, err := pg.Assets().ListTaskScope(taskID)
	if err != nil {
		return
	}
	seen := map[string]bool{}
	var domains []string
	for _, ts := range scope {
		if ts.Kind != "root_domain" && ts.Kind != "subdomain" {
			continue
		}
		d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ts.Domain)), ".")
		if d != "" && !seen[d] {
			seen[d] = true
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return
	}
	reconRuns.Lock()
	if reconRuns.run[taskID] {
		reconRuns.Unlock()
		return
	}
	reconRuns.run[taskID] = true
	reconRuns.Unlock()

	store := pg.Exploration(t.ExpID)
	emit := func(summary string) {
		if _, err := store.AppendActivity(db.Activity{
			Worker: "recon", Kind: "text", Summary: summary,
		}); err != nil {
			log.Printf("[recon] task %s activity emit failed: %v", t.ID, err)
		}
	}
	emit("recon pipeline auto-started on " + strconv.Itoa(len(domains)) + " in-scope domain(s)")
	proxy := s.m.ProxyAddrForOwner(t.OwnerUserID)
	go func() {
		defer func() {
			reconRuns.Lock()
			reconRuns.run[taskID] = false
			reconRuns.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
		defer cancel()
		s.runReconPipeline(ctx, taskID, domains, proxy, s.m.ProxyCACert(), emit)
	}()
}

func (s *Server) runReconPipeline(ctx context.Context, taskID int64, domains []string, proxy, caCert string, emit func(string)) {
	pg := s.m.PG()
	runner := &recon.Runner{}
	res, err := runner.Run(ctx, domains, recon.Options{
		Proxy:      proxy,
		CACert:     caCert,
		NucleiTags: reconNucleiTags(),
		MaxHosts:   500,
	})
	if err != nil {
		emit("recon pipeline failed: " + err.Error())
		return
	}

	// Persist records into the asset store. Counts are reported per type.
	counts := map[string]int{}
	assets := pg.Assets()
	upsert := func(kind string, fn func() error) {
		if err := fn(); err != nil {
			log.Printf("[recon] task %d %s upsert: %v", taskID, kind, err)
			return
		}
		counts[kind]++
	}
	for _, rec := range res.Subdomains {
		d := rec.Domain
		upsert("subdomain", func() error {
			_, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: d, TaskID: taskID})
			return err
		})
	}
	ipByHost := map[string][]string{}
	for _, rc := range res.Resolves {
		ipByHost[rc.Host] = append(append([]string{}, rc.IPv4...), rc.IPv6...)
		for _, ip := range append(append([]string{}, rc.IPv4...), rc.IPv6...) {
			ipCopy := ip
			host := rc.Host
			upsert("ip", func() error {
				_, err := assets.UpsertIP(db.UpsertIPReq{IP: ipCopy, BoundDomains: []string{host}, TaskID: taskID})
				return err
			})
		}
	}
	for _, p := range res.Ports {
		pp := p
		upsert("port", func() error {
			return assets.AppendIPPort(pp.IP, pp.Port, "")
		})
	}
	for _, h := range res.Hosts {
		hr := h
		ips := hr.IPs
		if len(ips) == 0 {
			ips = ipByHost[hr.Host]
		}
		ip := ""
		if len(ips) > 0 {
			ip = ips[0]
		}
		upsert("service", func() error {
			_, err := assets.UpsertHTTPService(db.UpsertHTTPServiceReq{
				URL: hr.URL, Technologies: hr.Technologies,
				StatusCode:    intPtrOrNil(hr.StatusCode),
				ContentLength: int64PtrOrNil(hr.ContentLength),
				PageTitle:     hr.Title, FaviconMMH3: hr.FaviconMMH3,
				IP: ip, TaskID: taskID,
			})
			return err
		})
	}
	for _, ep := range res.Endpoints {
		er := ep
		upsert("endpoint", func() error {
			_, err := assets.UpsertEndpoint(db.UpsertEndpointReq{
				URL: er.URL, Method: er.Method, Params: er.Params, TaskID: taskID,
			})
			return err
		})
	}

	// Stage summary into the activity feed.
	var sb strings.Builder
	sb.WriteString("recon pipeline finished: ")
	for _, st := range res.Stages {
		sb.WriteString(st.Name)
		sb.WriteString("=")
		sb.WriteString(st.Status)
		if st.Error != "" {
			sb.WriteString("(")
			sb.WriteString(st.Error)
			sb.WriteString(")")
		}
		if st.Rows > 0 {
			sb.WriteString("(")
			sb.WriteString(strconv.Itoa(st.Rows))
			sb.WriteString(" rows)")
		}
		sb.WriteString(" ")
	}
	sb.WriteString("| assets upserted: subdomains=")
	sb.WriteString(strconv.Itoa(counts["subdomain"]))
	sb.WriteString(" ips=")
	sb.WriteString(strconv.Itoa(counts["ip"]))
	sb.WriteString(" ports=")
	sb.WriteString(strconv.Itoa(counts["port"]))
	sb.WriteString(" services=")
	sb.WriteString(strconv.Itoa(counts["service"]))
	sb.WriteString(" endpoints=")
	sb.WriteString(strconv.Itoa(counts["endpoint"]))
	if len(res.Matches) > 0 {
		sb.WriteString(" nuclei_matches=")
		sb.WriteString(strconv.Itoa(len(res.Matches)))
	}
	if len(res.Skipped) > 0 {
		sb.WriteString(" skipped: ")
		sb.WriteString(strings.Join(res.Skipped, "; "))
	}
	emit(sb.String())

	// Nuclei matches are observations only — they feed the activity feed,
	// never findings directly (mandatory verification stays downstream).
	for i, m := range res.Matches {
		if i >= 50 {
			emit("recon: nuclei match output truncated at 50 of " + strconv.Itoa(len(res.Matches)))
			break
		}
		emit("nuclei [" + m.Severity + "] " + m.TemplateID + " on " + m.Host + " (" + m.Name + ") — unverified observation")
	}
}

func reconNucleiTags() string {
	// Explicit operator override; otherwise the pipeline derives tags from
	// detected technologies (recon.deriveNucleiTags).
	return os.Getenv("ARTEX_RECON_NUCLEI_TAGS")
}

func intPtrOrNil(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}

func int64PtrOrNil(v int64) *int64 {
	if v == 0 {
		return nil
	}
	return &v
}
