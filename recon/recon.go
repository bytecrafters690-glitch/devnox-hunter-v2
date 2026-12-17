// Package recon implements the deterministic Tier-1 reconnaissance pipeline:
// subfinder -> dnsx -> naabu -> httpx -> katana(+param extraction) -> optional
// tech-tagged nuclei. Every stage is a bounded, no-shell subprocess invocation
// whose JSONL output is parsed into neutral records; the caller persists them.
// The package performs no LLM work and never invents targets — the domain list
// is supplied by the caller (server derives it from declared task scope).
package recon

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

// Record kinds emitted by the pipeline. The server maps them onto the asset
// store; recon itself stays storage-agnostic.
type SubdomainRecord struct {
	Domain string   `json:"domain"`
	Source []string `json:"source,omitempty"`
}

type ResolveRecord struct {
	Host string   `json:"host"`
	IPv4 []string `json:"ipv4,omitempty"`
	IPv6 []string `json:"ipv6,omitempty"`
}

type PortRecord struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type HTTPHostRecord struct {
	URL           string   `json:"url"`
	Host          string   `json:"host"`
	IPs           []string `json:"ips,omitempty"`
	StatusCode    int      `json:"status_code"`
	ContentLength int64    `json:"content_length"`
	Title         string   `json:"title,omitempty"`
	Technologies  []string `json:"technologies,omitempty"`
	WebServer     string   `json:"webserver,omitempty"`
	FaviconMMH3   string   `json:"favicon_mmh3,omitempty"`
}

type EndpointRecord struct {
	URL    string           `json:"url"`
	Method string           `json:"method"`
	Params []map[string]any `json:"params,omitempty"`
}

type NucleiMatch struct {
	TemplateID string `json:"template-id"`
	Host       string `json:"host"`
	Type       string `json:"type"`
	Severity   string `json:"severity"`
	Name       string `json:"-"`
	Matcher    string `json:"matcher-name"`
}

// Result aggregates everything the pipeline produced, plus per-stage stats.
type Result struct {
	Domains    []string            `json:"domains"`
	Subdomains []SubdomainRecord   `json:"subdomains,omitempty"`
	Resolves   []ResolveRecord     `json:"resolves,omitempty"`
	Ports      []PortRecord        `json:"ports,omitempty"`
	Hosts      []HTTPHostRecord    `json:"hosts,omitempty"`
	Endpoints  []EndpointRecord    `json:"endpoints,omitempty"`
	Matches    []NucleiMatch       `json:"matches,omitempty"`
	Stages     []StageStat         `json:"stages"`
	Skipped    []string            `json:"skipped,omitempty"`
}

type StageStat struct {
	Name      string `json:"name"`
	Binary    string `json:"binary"`
	Status    string `json:"status"` // completed|failed|skipped
	Rows      int    `json:"rows"`
	Duration  string `json:"duration"`
	Error     string `json:"error,omitempty"`
}

// ExecFunc runs one stage binary and returns its combined stdout. It must
// enforce the context deadline itself; recon adds its own per-stage timeout.
type ExecFunc func(ctx context.Context, name string, args []string, env []string, dir string) ([]byte, error)

// Options controls the pipeline. Zero values select safe defaults.
type Options struct {
	// Proxy is exported to child processes as HTTP_PROXY/HTTPS_PROXY.
	Proxy string
	// CACert is the recording proxy's MITM CA; exported to children so TLS
	// clients (curl/openssl/python-requests/node) trust proxied connections.
	CACert string
	// NucleiTags enables the final tech-tagged nuclei stage when non-empty.
	NucleiTags string
	// MaxSubdomains caps unique subdomains fed downstream (0 = 5000).
	MaxSubdomains int
	// MaxHosts caps hosts sent to katana/nuclei (0 = 500).
	MaxHosts int
	// StageTimeout bounds each stage; 0 uses the per-stage default.
	StageTimeout time.Duration
	// WorkDir, when set, receives per-stage input files.
	WorkDir string
}

// Runner executes the pipeline. Exec may be nil to use the real exec.Command.
type Runner struct {
	Exec ExecFunc
}

func (r *Runner) exec() ExecFunc {
	if r.Exec != nil {
		return r.Exec
	}
	return realExec
}

func realExec(ctx context.Context, name string, args []string, env []string, dir string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = append(os.Environ(), env...)
	if dir != "" {
		cmd.Dir = dir
	}
	return cmd.Output()
}

var stageTimeouts = map[string]time.Duration{
	"subfinder": 3 * time.Minute,
	"dnsx":      2 * time.Minute,
	"naabu":     5 * time.Minute,
	"httpx":     3 * time.Minute,
	"katana":     5 * time.Minute,
	"paramspider": 8 * time.Minute,
	"nuclei":     10 * time.Minute,
}

const maxStageOutput = 32 << 20 // 32 MiB stdout cap per stage

// Run executes the full pipeline over the given root domains. Stage failures
// are recorded in Result.Stages and do not abort later stages that have input;
// only a missing first stage aborts the chain.
func (r *Runner) Run(ctx context.Context, domains []string, opts Options) (*Result, error) {
	res := &Result{Domains: append([]string(nil), domains...)}
	if len(domains) == 0 {
		return res, fmt.Errorf("recon: no in-scope domains supplied")
	}
	maxSubs := opts.MaxSubdomains
	if maxSubs <= 0 {
		maxSubs = 5000
	}
	maxHosts := opts.MaxHosts
	if maxHosts <= 0 {
		maxHosts = 500
	}

	dir, cleanup, err := stageWorkDir(opts.WorkDir)
	if err != nil {
		return res, err
	}
	defer cleanup()

	execFn := r.exec()
	env := proxyEnv(opts.Proxy, opts.CACert)

	// Stage 1: subfinder — passive subdomain enumeration per root domain.
	subs := map[string]SubdomainRecord{}
	for _, d := range domains {
		out, stat := r.runStage(ctx, execFn, env, dir, "subfinder", StageTimeout(opts, "subfinder"),
			"-d", d, "-silent", "-json")
		res.Stages = append(res.Stages, stat)
		if stat.Status != "completed" {
			continue
		}
		for _, rec := range parseSubfinder(out) {
			if _, seen := subs[rec.Domain]; !seen && len(subs) < maxSubs {
				subs[rec.Domain] = rec
			}
		}
	}
	for _, rec := range subs {
		res.Subdomains = append(res.Subdomains, rec)
	}
	sort.Slice(res.Subdomains, func(i, j int) bool { return res.Subdomains[i].Domain < res.Subdomains[j].Domain })

	// Union of root domains + discovered subdomains feeds dnsx.
	dnsInput := append([]string(nil), domains...)
	for _, s := range res.Subdomains {
		dnsInput = append(dnsInput, s.Domain)
	}

	// Stage 2: dnsx — resolve hosts to addresses.
	var resolves []ResolveRecord
	if hosts := uniqueStrings(dnsInput); len(hosts) > 0 {
		listFile := writeLines(dir, "dnsx-input.txt", hosts)
		out, stat := r.runStage(ctx, execFn, env, dir, "dnsx", StageTimeout(opts, "dnsx"),
			"-l", listFile, "-a", "-aaaa", "-resp", "-json", "-silent")
		res.Stages = append(res.Stages, stat)
		if stat.Status == "completed" {
			resolves = parseDnsx(out)
		}
	}
	res.Resolves = resolves

	resolvedHosts := map[string][]string{} // host -> ips (v4 preferred downstream)
	var allIPs []string
	for _, rc := range resolves {
		ips := append(append([]string{}, rc.IPv4...), rc.IPv6...)
		resolvedHosts[rc.Host] = ips
		allIPs = append(allIPs, ips...)
	}
	allIPs = uniqueStrings(allIPs)

	// Stage 3: naabu — port scan resolved IPs.
	var ports []PortRecord
	if len(allIPs) > 0 {
		// naabu accepts a comma-separated -host list.
		const maxScanIPs = 200
		scanIPs := allIPs
		if len(scanIPs) > maxScanIPs {
			scanIPs = scanIPs[:maxScanIPs]
			res.Skipped = append(res.Skipped, fmt.Sprintf("naabu: %d IPs beyond the %d-IP scan cap were skipped", len(allIPs)-maxScanIPs, maxScanIPs))
		}
		out, stat := r.runStage(ctx, execFn, env, dir, "naabu", StageTimeout(opts, "naabu"),
			"-host", strings.Join(scanIPs, ","), "-top-ports", "1000", "-json", "-silent")
		res.Stages = append(res.Stages, stat)
		if stat.Status == "completed" {
			ports = parseNaabu(out)
		}
	}
	res.Ports = ports

	// Stage 4: httpx — probe candidate URLs built from resolved host:port pairs
	// plus every resolved host on 80/443 as a fallback.
	probeURLs := buildProbeURLs(resolvedHosts, ports, maxHosts)
	var hosts []HTTPHostRecord
	if len(probeURLs) > 0 {
		listFile := writeLines(dir, "httpx-input.txt", probeURLs)
		out, stat := r.runStage(ctx, execFn, env, dir, "httpx", StageTimeout(opts, "httpx"),
			"-l", listFile, "-json", "-silent", "-tech-detect", "-title", "-status-code",
			"-content-length", "-web-server", "-favicon")
		res.Stages = append(res.Stages, stat)
		if stat.Status == "completed" {
			hosts = parseHttpx(out)
		}
	}
	res.Hosts = hosts

	// Stage 5: katana — crawl live hosts for endpoints; query params extracted
	// deterministically from discovered URLs.
	var endpoints []EndpointRecord
	if len(hosts) > 0 {
		liveURLs := make([]string, 0, len(hosts))
		for _, h := range hosts {
			liveURLs = append(liveURLs, h.URL)
		}
		listFile := writeLines(dir, "katana-input.txt", liveURLs)
		out, stat := r.runStage(ctx, execFn, env, dir, "katana", StageTimeout(opts, "katana"),
			"-list", listFile, "-j", "-silent", "-depth", "2", "-jc", "-or", "-ob")
		res.Stages = append(res.Stages, stat)
		if stat.Status == "completed" {
			endpoints = parseKatana(out)
		}
	}
	// Stage 5b: paramspider — mine archived URLs per root domain; query params
	// are extracted deterministically and merged into the endpoint set.
	if len(domains) > 0 {
		seen := map[string]bool{}
		for _, er := range endpoints {
			seen[er.URL] = true
		}
		for _, d := range domains {
			args := []string{"-d", d, "-s"}
			if opts.Proxy != "" {
				args = append(args, "--proxy", opts.Proxy)
			}
			out, stat := r.runStage(ctx, execFn, env, dir, "paramspider", StageTimeout(opts, "paramspider"), args...)
			res.Stages = append(res.Stages, stat)
			if stat.Status != "completed" {
				continue
			}
			for _, u := range parseURLLines(out) {
				if seen[u] {
					continue
				}
				seen[u] = true
				endpoints = append(endpoints, EndpointRecord{URL: u, Method: "GET", Params: urlParams(u)})
			}
		}
	}
	res.Endpoints = endpoints

	// Stage 6 (optional): tech-tagged nuclei over live hosts. Matches are
	// observations for downstream verification, never auto-findings. Tags come
	// from the caller or are derived from detected technologies.
	nucleiTags := opts.NucleiTags
	if nucleiTags == "" {
		nucleiTags = deriveNucleiTags(hosts)
	}
	if nucleiTags != "" && len(hosts) > 0 {
		liveURLs := make([]string, 0, len(hosts))
		for _, h := range hosts {
			liveURLs = append(liveURLs, h.URL)
		}
		listFile := writeLines(dir, "nuclei-input.txt", liveURLs)
		out, stat := r.runStage(ctx, execFn, env, dir, "nuclei", StageTimeout(opts, "nuclei"),
			"-l", listFile, "-tags", nucleiTags, "-json", "-silent", "-nc")
		res.Stages = append(res.Stages, stat)
		if stat.Status == "completed" {
			res.Matches = parseNuclei(out)
		}
	}

	return res, nil
}

func StageTimeout(opts Options, name string) time.Duration {
	if opts.StageTimeout > 0 {
		return opts.StageTimeout
	}
	if d, ok := stageTimeouts[name]; ok {
		return d
	}
	return 5 * time.Minute
}

func (r *Runner) runStage(ctx context.Context, execFn ExecFunc, env []string, dir, name string, timeout time.Duration, args ...string) ([]byte, StageStat) {
	stat := StageStat{Name: name, Binary: name, Status: "completed"}
	start := time.Now()
	defer func() { stat.Duration = time.Since(start).Round(time.Millisecond).String() }()

	sctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := execFn(sctx, name, args, env, dir)
	if len(out) > maxStageOutput {
		out = out[:maxStageOutput]
	}
	if err != nil {
		stat.Status = "failed"
		stat.Error = truncate(err.Error(), 400)
		return out, stat
	}
	stat.Rows = bytesLines(out)
	return out, stat
}

// proxyEnv mirrors the worker-shell egress contract (agent/worker.go): proxy
// vars for every scheme plus the MITM CA under every CA var a toolchain reads.
func proxyEnv(proxy, caCert string) []string {
	if proxy == "" && caCert == "" {
		return nil
	}
	var env []string
	if proxy != "" {
		env = append(env,
			"HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy,
			"http_proxy="+proxy, "https_proxy="+proxy,
			"ALL_PROXY="+proxy, "all_proxy="+proxy,
			"NODE_USE_ENV_PROXY=1",
		)
	}
	if caCert != "" {
		env = append(env,
			"SSL_CERT_FILE="+caCert,
			"CURL_CA_BUNDLE="+caCert,
			"REQUESTS_CA_BUNDLE="+caCert,
			"GIT_SSL_CAINFO="+caCert,
			"NODE_EXTRA_CA_CERTS="+caCert,
		)
	}
	return env
}

func stageWorkDir(base string) (string, func(), error) {
	if base != "" {
		if err := os.MkdirAll(base, 0o700); err != nil {
			return "", nil, fmt.Errorf("recon workdir: %w", err)
		}
		return base, func() {}, nil
	}
	d, err := os.MkdirTemp("", "artex-recon-")
	if err != nil {
		return "", nil, err
	}
	return d, func() { os.RemoveAll(d) }, nil
}

func writeLines(dir, name string, lines []string) string {
	p := dir + "/" + name
	f, err := os.Create(p)
	if err != nil {
		return ""
	}
	defer f.Close()
	for _, l := range lines {
		fmt.Fprintln(f, l)
	}
	return p
}

// --- parsers: each tolerates malformed lines and missing fields ---

func parseSubfinder(out []byte) []SubdomainRecord {
	var recs []SubdomainRecord
	forEachJSONLine(out, func(m map[string]any) {
		host, _ := m["host"].(string)
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if host == "" {
			return
		}
		src, _ := m["source"].(string)
		rec := SubdomainRecord{Domain: host}
		if src != "" {
			rec.Source = []string{src}
		}
		recs = append(recs, rec)
	})
	return recs
}

func parseDnsx(out []byte) []ResolveRecord {
	byHost := map[string]*ResolveRecord{}
	order := []string{}
	forEachJSONLine(out, func(m map[string]any) {
		host, _ := m["host"].(string)
		host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
		if host == "" {
			return
		}
		rec, ok := byHost[host]
		if !ok {
			rec = &ResolveRecord{Host: host}
			byHost[host] = rec
			order = append(order, host)
		}
		for _, k := range []string{"a", "A"} {
			if arr, ok := m[k].([]any); ok {
				for _, v := range arr {
					if s, ok := v.(string); ok && isIPv4(s) {
						rec.IPv4 = appendUnique(rec.IPv4, s)
					}
				}
			}
		}
		for _, k := range []string{"aaaa", "AAAA"} {
			if arr, ok := m[k].([]any); ok {
				for _, v := range arr {
					if s, ok := v.(string); ok && strings.Contains(s, ":") {
						rec.IPv6 = appendUnique(rec.IPv6, s)
					}
				}
			}
		}
		// Some dnsx versions emit "answer" sections instead of a/aaaa.
		if arr, ok := m["a"].([]any); ok && len(rec.IPv4) == 0 {
			for _, v := range arr {
				if s, ok := v.(string); ok && isIPv4(s) {
					rec.IPv4 = appendUnique(rec.IPv4, s)
				}
			}
		}
	})
	out2 := make([]ResolveRecord, 0, len(order))
	for _, h := range order {
		out2 = append(out2, *byHost[h])
	}
	return out2
}

func parseNaabu(out []byte) []PortRecord {
	var recs []PortRecord
	seen := map[string]bool{}
	forEachJSONLine(out, func(m map[string]any) {
		ip, _ := m["ip"].(string)
		if ip == "" {
			if h, _ := m["host"].(string); isIPv4(h) || strings.Contains(h, ":") {
				ip = h
			}
		}
		port := jsonInt(m["port"])
		if ip == "" || port <= 0 {
			return
		}
		key := fmt.Sprintf("%s:%d", ip, port)
		if seen[key] {
			return
		}
		seen[key] = true
		recs = append(recs, PortRecord{IP: ip, Port: port})
	})
	return recs
}

func parseHttpx(out []byte) []HTTPHostRecord {
	var recs []HTTPHostRecord
	forEachJSONLine(out, func(m map[string]any) {
		u, _ := m["url"].(string)
		if u == "" {
			u, _ = m["input"].(string)
		}
		if u == "" {
			return
		}
		rec := HTTPHostRecord{
			URL:           u,
			Host:          strField(m, "host", "hostname"),
			StatusCode:    jsonInt(m["status_code"]),
			ContentLength: jsonInt64(m["content_length"]),
			Title:         strField(m, "title"),
			WebServer:     strField(m, "webserver", "web-server"),
		}
		if tech, ok := m["tech"].([]any); ok {
			for _, t := range tech {
				if s, ok := t.(string); ok {
					rec.Technologies = appendUnique(rec.Technologies, s)
				}
			}
		}
		if dns, ok := m["a"].([]any); ok {
			for _, v := range dns {
				if s, ok := v.(string); ok {
					rec.IPs = appendUnique(rec.IPs, s)
				}
			}
		}
		if fav, ok := m["favicon"].(map[string]any); ok {
			if h, ok := fav["hash"].(string); ok {
				rec.FaviconMMH3 = h
			} else if h, ok := fav["mmh3"].(string); ok {
				rec.FaviconMMH3 = h
			}
		}
		recs = append(recs, rec)
	})
	return recs
}

func parseKatana(out []byte) []EndpointRecord {
	var recs []EndpointRecord
	forEachJSONLine(out, func(m map[string]any) {
		ep := ""
		method := "GET"
		if req, ok := m["request"].(map[string]any); ok {
			if s, ok := req["endpoint"].(string); ok {
				ep = s
			}
			if s, ok := req["method"].(string); ok && s != "" {
				method = strings.ToUpper(s)
			}
		}
		if ep == "" {
			if s, ok := m["endpoint"].(string); ok {
				ep = s
			}
		}
		if ep == "" {
			return
		}
		recs = append(recs, EndpointRecord{URL: ep, Method: method, Params: urlParams(ep)})
	})
	return recs
}

func parseNuclei(out []byte) []NucleiMatch {
	var recs []NucleiMatch
	forEachJSONLine(out, func(m map[string]any) {
		rec := NucleiMatch{
			TemplateID: strField(m, "template-id", "templateID"),
			Host:       strField(m, "host", "matched-at"),
			Type:       strField(m, "type"),
			Severity:   strField(m, "info", "severity"),
			Matcher:    strField(m, "matcher-name", "matcher"),
		}
		if info, ok := m["info"].(map[string]any); ok {
			if n, ok := info["name"].(string); ok {
				rec.Name = n
			}
			if s, ok := info["severity"].(string); ok {
				rec.Severity = s
			}
		}
		if rec.TemplateID == "" && rec.Host == "" {
			return
		}
		recs = append(recs, rec)
	})
	return recs
}

// urlParams extracts query parameters deterministically from a URL. Path
// segments and fragments are never treated as parameters.
func urlParams(raw string) []map[string]any {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return nil
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(q))
	for k, vs := range q {
		for _, v := range vs {
			out = append(out, map[string]any{"key": k, "value": v})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["key"].(string) < out[j]["key"].(string)
	})
	return out
}

// webPorts are the ports httpx is allowed to probe. naabu's top-1000 sweep
// returns hundreds of rows on noisy networks; probing every one as HTTP is
// both slow and meaningless, so only web-relevant ports become candidates.
var webPorts = map[int]bool{
	80: true, 443: true, 3000: true, 5000: true, 5601: true, 7001: true,
	8000: true, 8008: true, 8080: true, 8081: true, 8443: true, 8888: true,
	9000: true, 9090: true, 9200: true, 10000: true,
}

// buildProbeURLs constructs the httpx input list: every resolved host on its
// discovered WEB ports first, then each host on 80/443 as fallback. Capped.
func buildProbeURLs(resolved map[string][]string, ports []PortRecord, max int) []string {
	portByIP := map[string][]int{}
	for _, p := range ports {
		dup := false
		for _, x := range portByIP[p.IP] {
			if x == p.Port {
				dup = true
				break
			}
		}
		if !dup {
			portByIP[p.IP] = append(portByIP[p.IP], p.Port)
		}
	}
	seen := map[string]bool{}
	var urls []string
	add := func(u string) {
		if len(urls) >= max || seen[u] {
			return
		}
		seen[u] = true
		urls = append(urls, u)
	}
	// Host-aware: probe hostnames (nicer titles/tech) before bare IPs.
	hosts := make([]string, 0, len(resolved))
	for h := range resolved {
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	for _, h := range hosts {
		ips := resolved[h]
		if len(ips) == 0 {
			add("https://" + h)
			add("http://" + h)
			continue
		}
		var ps []int
		for _, ip := range ips {
			for _, p := range portByIP[ip] {
				if webPorts[p] {
					ps = append(ps, p)
				}
			}
		}
		ps = uniqueInts(ps)
		if len(ps) == 0 {
			ps = []int{443, 80}
		}
		for _, p := range ps {
			scheme := "http"
			if p == 443 || p == 8443 || p == 4443 {
				scheme = "https"
			}
			add(fmt.Sprintf("%s://%s:%d", scheme, h, p))
		}
	}
	return urls
}

// parseURLLines extracts http(s) URLs from free-form tool output (paramspider
// streams one URL per line, possibly with log noise).
func parseURLLines(out []byte) []string {
	var urls []string
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			continue
		}
		if u, err := url.Parse(line); err == nil && u.Host != "" {
			urls = append(urls, line)
		}
	}
	return urls
}

// techNucleiTags maps detected web technologies to nuclei template tags.
// Only well-known mappings are included; unknown tech contributes nothing.
var techNucleiTags = map[string]string{
	"wordpress": "wordpress", "joomla": "joomla", "drupal": "drupal",
	"magento": "magento", "shopify": "shopify", "laravel": "laravel",
	"asp.net": "aspnet", "asp.net mvc": "aspnet", "iis": "iis",
	"apache": "apache", "nginx": "nginx", "tomcat": "tomcat",
	"spring": "spring", "django": "django", "flask": "flask",
	"phpmyadmin": "phpmyadmin", "jenkins": "jenkins", "grafana": "grafana",
	"kibana": "kibana", "confluence": "confluence", "jira": "jira",
	"exchange": "exchange", "sharepoint": "sharepoint", "citrix": "citrix",
	"pulse secure": "pulse", "fortinet": "fortinet", "pan-os": "paloalto",
	"vmware": "vmware", "esxi": "esxi", "oracle": "oracle",
	"websphere": "websphere", "weblogic": "weblogic", "coldfusion": "coldfusion",
	"solr": "solr", "elasticsearch": "elasticsearch", "kafka": "kafka",
	"redis": "redis", "mongodb": "mongodb", "docker": "docker",
	"kubernetes": "kubernetes", "harbor": "harbor", "nexus": "nexus",
	"sonarqube": "sonarqube", "zabbix": "zabbix", "nagios": "nagios",
	"prtg": "prtg", "centreon": "centreon", "roundcube": "roundcube",
	"zimbra": "zimbra", "sogo": "sogo", "nextcloud": "nextcloud",
	"owncloud": "owncloud", "matomo": "matomo", "piwik": "matomo",
	"mediawiki": "mediawiki", "dokuwiki": "dokuwiki", "concrete5": "concrete5",
	"typo3": "typo3", "modx": "modx", "umbraco": "umbraco",
	"episerver": "episerver", "sitecore": "sitecore",
	"rails": "rails", "nodejs": "nodejs", "express": "express",
	"react": "react", "angular": "angular", "vuejs": "vuejs", "vue": "vuejs",
	"jquery": "jquery", "bootstrap": "bootstrap", "tailwind": "tailwindcss",
}

// deriveNucleiTags converts detected technologies into a comma-separated
// nuclei -tags value. Returns "" when nothing maps (stage stays disabled).
func deriveNucleiTags(hosts []HTTPHostRecord) string {
	seen := map[string]bool{}
	var tags []string
	for _, h := range hosts {
		for _, tech := range h.Technologies {
			t := strings.ToLower(strings.TrimSpace(tech))
			// Technologies may arrive as "WordPress 6.4" or "Nginx 1.25".
			for probe, tag := range techNucleiTags {
				if strings.HasPrefix(t, probe) {
					if !seen[tag] {
						seen[tag] = true
						tags = append(tags, tag)
					}
					break
				}
			}
		}
	}
	// Bound the tag set — nuclei slows down linearly with template count.
	if len(tags) > 8 {
		tags = tags[:8]
	}
	return strings.Join(tags, ",")
}

// --- small helpers ---

func forEachJSONLine(out []byte, fn func(map[string]any)) {
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) == nil {
			fn(m)
		}
	}
}

func bytesLines(b []byte) int {
	n := 0
	for _, c := range b {
		if c == '\n' {
			n++
		}
	}
	return n
}

func jsonInt(v any) int {
	switch n := v.(type) {
	case float64:
		return int(n)
	case string:
		var i int
		fmt.Sscanf(n, "%d", &i)
		return i
	}
	return 0
}

func jsonInt64(v any) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case string:
		var i int64
		fmt.Sscanf(n, "%d", &i)
		return i
	}
	return 0
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[k].(string); ok {
			return s
		}
	}
	return ""
}

func isIPv4(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func uniqueInts(in []int) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(in))
	for _, v := range in {
		if v > 0 && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Ints(out)
	return out
}

func appendUnique(in []string, v string) []string {
	for _, s := range in {
		if s == v {
			return in
		}
	}
	return append(in, v)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
