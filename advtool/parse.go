package advtool

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// ParseOutput is the structured view of one run.
type ParseOutput struct {
	Summary      map[string]any
	Observations []map[string]any
	Note         string
}

const maxObservations = 300

// ParseOutput turns raw tool output into structured data. It never invents
// results: an output it cannot recognize yields counts plus the bounded text.
func Parse(parser, stdout, stderr string, artifact []byte) ParseOutput {
	switch parser {
	case "nuclei":
		return parseNuclei(stdout)
	case "kiterunner":
		return parseKiterunner(stdout)
	case "masscan":
		return parseMasscan(stdout)
	case "testssl":
		return parseTestSSL(artifact, stdout)
	case "hydra":
		return parseHydra(artifact, stdout)
	case "jwt_crack":
		return parseJWTCrack(stdout, stderr)
	case "jwt":
		return ParseOutput{Summary: map[string]any{}}
	case "ghidra":
		return parseGhidra(stdout)
	case "metasploit":
		return parseMetasploit(stdout)
	case "metasploit_info":
		return parseMetasploitInfo(stdout)
	case "metasploit_exploit":
		return parseMetasploitExploit(stdout, stderr)
	case "routersploit_search":
		return parseRouterSploitSearch(stdout)
	case "routersploit_info":
		return parseRouterSploitInfo(stdout)
	case "routersploit_check":
		return parseRouterSploitRun(stdout, "check")
	case "routersploit_exploit":
		return parseRouterSploitRun(stdout, "exploit")
	case "sliver_generate":
		return parseSliverGenerate(stdout)
	case "generic":
		return ParseOutput{Summary: map[string]any{"version": extractVersion(stdout + "\n" + stderr)}}
	case "osv":
		return parseOSV(stdout)
	}
	return ParseOutput{Summary: map[string]any{}}
}

func capObservations(in []map[string]any) ([]map[string]any, string) {
	if len(in) <= maxObservations {
		return in, ""
	}
	return in[:maxObservations], "observations truncated at " + strconv.Itoa(maxObservations)
}

// --- nuclei ---

func parseNuclei(out string) ParseOutput {
	sevCount := map[string]int{}
	types := map[string]int{}
	var obs []map[string]any
	var malformed int
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			malformed++
			continue
		}
		info, _ := m["info"].(map[string]any)
		severity, _ := info["severity"].(string)
		name, _ := info["name"].(string)
		if severity == "" {
			severity = "unknown"
		}
		sevCount[strings.ToLower(severity)]++
		if typ, _ := m["type"].(string); typ != "" {
			types[typ]++
		}
		if len(obs) >= maxObservations {
			continue
		}
		o := map[string]any{
			"template_id": strField(m, "template-id"),
			"name":        name,
			"severity":    severity,
			"type":        strField(m, "type"),
			"host":        strField(m, "host"),
			"matched_at":  strField(m, "matched-at"),
			"ip":          strField(m, "ip"),
			"matcher":     strField(m, "matcher-name"),
			"timestamp":   strField(m, "timestamp"),
			"curl":        truncate(strField(m, "curl-command"), 500),
		}
		if ex, ok := m["extracted-results"].([]any); ok && len(ex) > 0 {
			if b, err := json.Marshal(ex); err == nil {
				o["extracted"] = truncate(string(b), 1000)
			}
		}
		obs = append(obs, o)
	}
	obs, note := capObservations(obs)
	p := ParseOutput{Summary: map[string]any{
		"results": len(obs), "by_severity": sevCount, "by_type": types,
	}, Observations: obs, Note: note}
	if malformed > 0 {
		p.Summary["malformed_lines"] = malformed
	}
	if len(obs) == 0 {
		p.Note = joinNote(p.Note, "nuclei reported no matches for the selected templates")
	}
	return p
}

func strField(m map[string]any, key string) string {
	v, _ := m[key].(string)
	return v
}

// --- kiterunner ---

var kiterunnerTextRe = regexp.MustCompile(`^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\d{3})\s+(\S+)`)

// Kiterunner emits one JSON log object per result (the -o flag selects the log
// format, not a result array); older builds print a text line instead. Both are
// accepted and normalized to {method,url,status}.
func parseKiterunner(out string) ParseOutput {
	var obs []map[string]any
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || len(obs) >= maxObservations {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) != nil {
				continue
			}
			u := firstString(m, "url", "uri", "path", "target")
			status := firstInt(m, "status", "status_code", "statusCode")
			if u == "" {
				if msg := strField(m, "message"); strings.Contains(msg, "://") {
					if f := strings.Fields(msg); len(f) >= 1 {
						u = lastURL(f)
					}
				}
			}
			if u == "" || status == 0 {
				continue
			}
			obs = append(obs, map[string]any{
				"method": firstString(m, "method", "verb"),
				"url":    truncate(u, 2000),
				"status": status,
				"length": firstInt(m, "length", "size", "content_length", "contentLength"),
			})
			continue
		}
		if m := kiterunnerTextRe.FindStringSubmatch(line); m != nil {
			code, _ := strconv.Atoi(m[2])
			obs = append(obs, map[string]any{"method": m[1], "status": code, "url": truncate(m[3], 2000)})
		}
	}
	obs, note := capObservations(obs)
	p := ParseOutput{Summary: map[string]any{"hits": len(obs), "wordlist": "text"}, Observations: obs, Note: note}
	p.Note = joinNote(p.Note, "Kiterunner output is a stream of log records; review hits before reporting routes")
	return p
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

func firstInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		switch v := m[k].(type) {
		case float64:
			return int(v)
		case json.Number:
			n, _ := v.Int64()
			return int(n)
		}
	}
	return 0
}

func lastURL(fields []string) string {
	for _, f := range fields {
		if strings.Contains(f, "://") {
			return f
		}
	}
	return ""
}

// --- masscan ---

type masscanXML struct {
	XMLName xml.Name `xml:"nmaprun"`
	Hosts   []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"addrtype,attr"`
		} `xml:"address"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State  string `xml:"state,attr"`
				Reason string `xml:"reason,attr"`
			} `xml:"state"`
			Service struct {
				Name string `xml:"name,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

func parseMasscan(out string) ParseOutput {
	start := strings.Index(out, "<nmaprun")
	if start < 0 {
		return ParseOutput{Summary: map[string]any{"open_ports": 0}, Note: "masscan produced no XML report"}
	}
	var doc masscanXML
	if err := xml.Unmarshal([]byte(out[start:]), &doc); err != nil {
		return ParseOutput{Summary: map[string]any{"parse_error": truncate(err.Error(), 300)}}
	}
	var obs []map[string]any
	for _, h := range doc.Hosts {
		addr := ""
		for _, a := range h.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" || addr == "" {
				addr = a.Addr
			}
		}
		for _, p := range h.Ports {
			if len(obs) >= maxObservations {
				break
			}
			obs = append(obs, map[string]any{
				"host": addr, "protocol": p.Protocol, "port": p.PortID,
				"state": p.State.State, "reason": p.State.Reason, "service": p.Service.Name,
			})
		}
	}
	obs, note := capObservations(obs)
	return ParseOutput{Summary: map[string]any{"open_ports": len(obs), "hosts": len(doc.Hosts)}, Observations: obs, Note: note}
}

// --- testssl ---

func parseTestSSL(artifact []byte, stdout string) ParseOutput {
	text := strings.TrimSpace(string(artifact))
	if text == "" {
		return ParseOutput{Summary: map[string]any{"findings": 0}, Note: "testssl wrote no JSON report; stderr/stdout retained"}
	}
	var entries []map[string]any
	if err := json.Unmarshal([]byte(text), &entries); err != nil {
		var single map[string]any
		if err2 := json.Unmarshal([]byte(text), &single); err2 != nil {
			return ParseOutput{Summary: map[string]any{"parse_error": truncate(err.Error(), 300)}}
		}
		entries = []map[string]any{single}
	}
	bySeverity := map[string]int{}
	var obs []map[string]any
	for _, e := range entries {
		sev := strings.ToUpper(strField(e, "severity"))
		if sev == "" {
			continue
		}
		sev = strings.ToLower(sev)
		bySeverity[sev]++
		if sev == "ok" || sev == "info" || sev == "debug" {
			continue
		}
		if len(obs) >= maxObservations {
			continue
		}
		obs = append(obs, map[string]any{
			"id": strField(e, "id"), "severity": sev, "finding": truncate(strField(e, "finding"), 800),
			"cve": strField(e, "cve"), "cwe": strField(e, "cwe"),
			"host": strField(e, "ip"), "port": strField(e, "port"),
		})
	}
	obs, note := capObservations(obs)
	return ParseOutput{Summary: map[string]any{"entries": len(entries), "by_severity": bySeverity}, Observations: obs, Note: note}
}

// --- hydra ---

var hydraSuccessRe = regexp.MustCompile(`^\[(\d+)\]\[([^\]]+)\]\s+host:\s*(\S+)\s+login:\s*(\S+)\s+password:\s*(.*)$`)

// parseHydra reads the artifact hydra writes with -o. Successful credentials are
// returned with the password replaced: DEVNOX HUNTER never stores a discovered
// plaintext password.
func parseHydra(artifact []byte, stdout string) ParseOutput {
	var obs []map[string]any
	for _, line := range strings.Split(string(artifact), "\n") {
		m := hydraSuccessRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || len(obs) >= maxObservations {
			continue
		}
		port, _ := strconv.Atoi(m[1])
		obs = append(obs, map[string]any{
			"port": port, "service": m[2], "host": m[3], "username": m[4],
			"password": redactedMark, "success": true,
		})
	}
	note := "successful passwords are not persisted; re-test interactively if needed"
	if len(obs) == 0 {
		note = "no valid credentials found in this bounded test"
	}
	return ParseOutput{Summary: map[string]any{"credentials_found": len(obs)}, Observations: obs, Note: note}
}

// --- jwt crack ---

var jwtSecretRe = regexp.MustCompile(`(?i)(?:password|secret|key)\s*(?:is|found)?\s*[:=]\s*(\S+)`)

func parseJWTCrack(stdout, stderr string) ParseOutput {
	text := stdout + "\n" + stderr
	if m := jwtSecretRe.FindStringSubmatch(text); m != nil {
		secret := strings.Trim(m[1], `"'`)
		return ParseOutput{
			Summary:      map[string]any{"found": true, "secret_masked": maskSecret(secret)},
			Observations: []map[string]any{{"found": true, "secret": redactedMark}},
			Note:         "the recovered secret is not stored; use it only within the authorized engagement",
		}
	}
	return ParseOutput{Summary: map[string]any{"found": false}, Note: "no secret matched the supplied wordlist (or the token is not HMAC-signed)"}
}

func maskSecret(s string) string {
	if len(s) <= 2 {
		return redactedMark
	}
	return s[:2] + strings.Repeat("*", 6)
}

// --- ghidra ---

func parseGhidra(stdout string) ParseOutput {
	const marker = "ARTEX_SUMMARY_JSON:"
	idx := strings.LastIndex(stdout, marker)
	if idx < 0 {
		return ParseOutput{Summary: map[string]any{"summary": "missing"}, Note: "the Ghidra analysis script did not emit its summary marker"}
	}
	line := stdout[idx+len(marker):]
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &m); err != nil {
		return ParseOutput{Summary: map[string]any{"summary": "malformed", "parse_error": truncate(err.Error(), 300)}}
	}
	return ParseOutput{Summary: m, Note: "static analysis summary only; it is not a vulnerability assessment"}
}

// --- metasploit ---

var (
	msfColumns = regexp.MustCompile(`\s{2,}`)
	msfDateRe  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	msfRanks   = map[string]bool{
		"manual": true, "excellent": true, "great": true, "good": true,
		"normal": true, "average": true, "low": true, "awful": true,
	}
)

// msfRankOrder orders search results so module resolution prefers the module
// with the highest reliability rank msfconsole reported.
var msfRankOrder = map[string]int{
	"excellent": 1, "great": 2, "good": 3, "normal": 4,
	"average": 5, "low": 6, "manual": 7, "awful": 8,
}

// PickModuleByPrefix chooses one module from parsed search observations. It only
// returns a module the search itself listed and that matches the prefix; an
// empty result means nothing matched, and the caller must not guess.
func PickModuleByPrefix(observations []map[string]any, prefix string) string {
	best, bestRank := "", 1<<30
	for _, o := range observations {
		m, _ := o["module"].(string)
		m = strings.TrimSpace(m)
		if m == "" || !strings.HasPrefix(m, prefix) {
			continue
		}
		rank := 99
		if r, ok := o["rank"].(string); ok {
			if v, exists := msfRankOrder[strings.ToLower(r)]; exists {
				rank = v
			}
		}
		if rank < bestRank {
			best, bestRank = m, rank
		}
	}
	return best
}

func parseMetasploit(out string) ParseOutput {
	var obs []map[string]any
	started := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if !started {
			if strings.HasPrefix(strings.TrimSpace(line), "#") && strings.Contains(line, "Name") && strings.Contains(line, "Rank") {
				started = true
			}
			continue
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "---") {
			continue
		}
		cols := msfColumns.Split(trimmed, -1)
		idx, err := strconv.Atoi(cols[0])
		if err != nil || len(cols) < 2 {
			continue
		}
		if len(obs) >= maxObservations {
			continue
		}
		o := map[string]any{"index": idx, "module": cols[1]}
		// An empty Disclosure Date collapses its column, so fields are located by
		// their own shape instead of by fixed position.
		rest := cols[2:]
		checkIdx := -1
		for i, c := range rest {
			lc := strings.ToLower(c)
			switch {
			case o["disclosure_date"] == nil && msfDateRe.MatchString(c):
				o["disclosure_date"] = c
			case o["rank"] == nil && msfRanks[lc]:
				o["rank"] = lc
			case checkIdx < 0 && (lc == "yes" || lc == "no"):
				o["check"] = lc
				checkIdx = i
			}
		}
		if checkIdx >= 0 && checkIdx+1 < len(rest) {
			if d := strings.TrimSpace(strings.Join(rest[checkIdx+1:], " ")); d != "" {
				o["description"] = truncate(d, 500)
			}
		}
		obs = append(obs, o)
	}
	obs, note := capObservations(obs)
	return ParseOutput{Summary: map[string]any{"matches": len(obs)}, Observations: obs, Note: note}
}

// msfInfoHeaderRe matches the key/value block msfconsole prints above the
// "Provided by:" section of `info <module>`.
var msfInfoHeaderRe = regexp.MustCompile(`^\s{0,8}(Name|Module|License|Rank|Platform|Arch|Disclosed|Disclosure Date|Privileged):\s*(.+?)\s*$`)

// parseMetasploitInfo turns `msfconsole -x "info <module>"` output into one
// metadata observation. It reads only what msfconsole printed; no module is
// executed. Output it cannot recognize yields an empty summary rather than a
// guessed record.
func parseMetasploitInfo(out string) ParseOutput {
	meta := map[string]string{}
	var authors, references, options, targets []map[string]any
	var desc []string
	checkSupported := ""
	optGroup := ""
	state := "header"
	for _, line := range strings.Split(out, "\n") {
		raw := strings.TrimRight(line, " \t\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		lower := strings.ToLower(trimmed)
		switch {
		case strings.HasPrefix(lower, "provided by:"):
			state = "authors"
			continue
		case strings.HasPrefix(lower, "check supported:"):
			state = "check"
			continue
		case strings.HasPrefix(lower, "basic options:"), strings.HasPrefix(lower, "module options"),
			strings.HasPrefix(lower, "payload options"):
			state = "options"
			optGroup = strings.TrimSuffix(trimmed, ":")
			continue
		case strings.HasPrefix(lower, "description:"):
			state = "description"
			continue
		case strings.HasPrefix(lower, "references:"):
			state = "references"
			continue
		case strings.HasPrefix(lower, "available targets:"), strings.HasPrefix(lower, "compatible targets:"):
			state = "targets"
			continue
		}
		switch state {
		case "header":
			if m := msfInfoHeaderRe.FindStringSubmatch(raw); m != nil {
				key := strings.ToLower(m[1])
				if key == "disclosure date" {
					key = "disclosed"
				}
				meta[key] = strings.TrimSpace(m[2])
			}
		case "authors":
			if len(authors) < 20 {
				authors = append(authors, map[string]any{"name": trimmed})
			}
		case "check":
			if checkSupported == "" {
				checkSupported = trimmed
			}
		case "description":
			desc = append(desc, trimmed)
		case "references":
			if len(references) < 30 {
				references = append(references, map[string]any{"url": trimmed})
			}
		case "options":
			// msfconsole aligns columns; an empty "Current Setting" collapses to
			// one gap, so Required can be the second or third field.
			cols := msfColumns.Split(trimmed, -1)
			reqIdx := 2
			if len(cols) >= 3 && (cols[1] == "yes" || cols[1] == "no") {
				reqIdx = 1
			}
			if len(cols) > reqIdx && (cols[reqIdx] == "yes" || cols[reqIdx] == "no") && len(options) < 60 {
				cur := ""
				if reqIdx == 2 {
					cur = cols[1]
				}
				o := map[string]any{
					"name": cols[0], "current_setting": cur,
					"required": cols[reqIdx] == "yes", "description": truncate(strings.Join(cols[reqIdx+1:], " "), 300),
				}
				if optGroup != "" && !strings.EqualFold(optGroup, "Basic options") {
					o["group"] = optGroup
				}
				options = append(options, o)
			}
		case "targets":
			cols := msfColumns.Split(trimmed, -1)
			if len(cols) >= 2 && len(targets) < 60 {
				if id, err := strconv.Atoi(cols[0]); err == nil {
					targets = append(targets, map[string]any{"id": id, "name": strings.TrimSpace(cols[1])})
				}
			}
		}
	}
	if len(meta) == 0 {
		return ParseOutput{Summary: map[string]any{}}
	}
	sum := map[string]any{
		"option_count": len(options), "target_count": len(targets), "reference_count": len(references),
	}
	if v := meta["module"]; v != "" {
		sum["module"] = v
	}
	if v := meta["name"]; v != "" {
		sum["name"] = v
	}
	if v := meta["rank"]; v != "" {
		sum["rank"] = v
	}
	if v := meta["platform"]; v != "" {
		sum["platform"] = v
	}
	if checkSupported != "" {
		sum["check_supported"] = strings.EqualFold(checkSupported, "yes")
	}
	o := map[string]any{}
	for k, v := range meta {
		o[k] = v
	}
	if checkSupported != "" {
		o["check_supported"] = strings.EqualFold(checkSupported, "yes")
	}
	if d := strings.Join(desc, " "); d != "" {
		o["description"] = truncate(d, 1500)
	}
	o["authors"] = authors
	o["options"] = options
	o["targets"] = targets
	o["references"] = references
	return ParseOutput{
		Summary: sum, Observations: []map[string]any{o},
		Note: "module metadata read from msfconsole; no module was executed",
	}
}

// --- routersploit (read-only inventory helper) ---

// jsonObject extracts the outermost JSON object, tolerating stray lines a tool
// may print around it.
func jsonObject(s string) string {
	i := strings.IndexByte(s, '{')
	j := strings.LastIndexByte(s, '}')
	if i < 0 || j <= i {
		return s
	}
	return s[i : j+1]
}

func parseRouterSploitSearch(out string) ParseOutput {
	var m struct {
		Query      string           `json:"query"`
		Scanned    int              `json:"scanned"`
		MatchCount int              `json:"match_count"`
		Truncated  bool             `json:"truncated"`
		Devices    map[string]int   `json:"devices"`
		Matches    []map[string]any `json:"matches"`
	}
	if json.Unmarshal([]byte(jsonObject(out)), &m) != nil {
		return ParseOutput{Summary: map[string]any{}}
	}
	obs, note := capObservations(m.Matches)
	return ParseOutput{
		Summary: map[string]any{
			"query": m.Query, "scanned": m.Scanned, "matches": m.MatchCount,
			"truncated": m.Truncated, "devices": m.Devices,
		},
		Observations: obs,
		Note:         joinNote(note, "read-only module inventory; no module was executed"),
	}
}

func parseRouterSploitInfo(out string) ParseOutput {
	var m map[string]any
	if json.Unmarshal([]byte(jsonObject(out)), &m) != nil || len(m) == 0 {
		return ParseOutput{Summary: map[string]any{}}
	}
	if errText, _ := m["error"].(string); errText != "" {
		return ParseOutput{Summary: m, Note: "the module inventory reported an error; nothing was executed"}
	}
	sum := map[string]any{}
	for _, k := range []string{"module", "name", "description", "devices", "authors", "references", "options", "import_error"} {
		if v, ok := m[k]; ok {
			sum[k] = v
		}
	}
	return ParseOutput{
		Summary: sum, Observations: []map[string]any{m},
		Note: "module metadata read from the installed RouterSploit tree; nothing was executed",
	}
}

// --- metasploit exploit / routersploit check+exploit / sliver generate ---

var (
	msfSessionOpenedRe = regexp.MustCompile(`(?i)session (\d+) opened`)
	sliverSavedRe      = regexp.MustCompile(`(?m)Implant saved to\s+(.+?)\s*$`)
	ansiCSIsRe         = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)
)

// stripANSI removes terminal color/control sequences and carriage returns so
// fixed-width tool output can be parsed.
func stripANSI(s string) string {
	return strings.ReplaceAll(ansiCSIsRe.ReplaceAllString(s, ""), "\r", "")
}

func parseMetasploitExploit(stdout, stderr string) ParseOutput {
	text := stripANSI(stdout + "\n" + stderr)
	var obs []map[string]any
	for _, m := range msfSessionOpenedRe.FindAllStringSubmatch(text, -1) {
		obs = append(obs, map[string]any{"kind": "metasploit_session", "session_id": m[1]})
	}
	lower := strings.ToLower(text)
	outcome := "unknown"
	switch {
	case len(obs) > 0:
		outcome = "session_opened"
	case strings.Contains(lower, "exploit completed, but no session was created"):
		outcome = "no_session"
	case strings.Contains(lower, "the target is not exploitable"), strings.Contains(lower, "not vulnerable"):
		outcome = "not_vulnerable"
	case strings.Contains(lower, "auxiliary module execution completed"), strings.Contains(lower, "exploit completed"):
		outcome = "completed"
	case strings.Contains(lower, "unknown module"), strings.Contains(lower, "invalid option"),
		strings.Contains(lower, "failed to load module"), strings.Contains(lower, "module not found"):
		outcome = "error"
	}
	obs, note := capObservations(obs)
	return ParseOutput{
		Summary:      map[string]any{"outcome": outcome, "sessions_opened": len(obs)},
		Observations: obs,
		Note:         joinNote("the stored transcript is the module output; verify any session manually", note),
	}
}

func parseRouterSploitRun(out, mode string) ParseOutput {
	var doc struct {
		Module     string   `json:"module"`
		Target     string   `json:"target"`
		Port       int      `json:"port"`
		Outcome    string   `json:"outcome"`
		Vulnerable *bool    `json:"vulnerable"`
		Error      string   `json:"error"`
		Messages   []string `json:"messages"`
	}
	for _, line := range strings.Split(stripANSI(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "ARTEX_JSON:") {
			continue
		}
		if json.Unmarshal([]byte(strings.TrimPrefix(line, "ARTEX_JSON:")), &doc) == nil {
			break
		}
	}
	if doc.Outcome == "" {
		return ParseOutput{Summary: map[string]any{"outcome": "unparsed"},
			Note: "the helper did not report a structured result; review the transcript"}
	}
	sum := map[string]any{"module": doc.Module, "target": doc.Target, "outcome": doc.Outcome}
	if doc.Port > 0 {
		sum["port"] = doc.Port
	}
	obs := []map[string]any{{
		"kind": "routersploit_" + mode, "module": doc.Module, "target": doc.Target,
		"port": doc.Port, "outcome": doc.Outcome,
	}}
	if doc.Vulnerable != nil {
		sum["vulnerable"] = *doc.Vulnerable
		obs[0]["vulnerable"] = *doc.Vulnerable
	}
	note := "module metadata and check result only; no exploitation was performed"
	if mode == "exploit" {
		note = "the module ran with explicit operator authorization; review the returned messages"
	}
	if doc.Error != "" {
		sum["error"] = truncate(doc.Error, 300)
	}
	if len(doc.Messages) > 0 {
		obs[0]["messages"] = capStrings(doc.Messages, 10)
	}
	return ParseOutput{Summary: sum, Observations: obs, Note: note}
}

func parseSliverGenerate(stdout string) ParseOutput {
	text := stripANSI(stdout)
	matches := sliverSavedRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return ParseOutput{Summary: map[string]any{"saved": false},
			Note: "the client did not report a saved implant; review the transcript"}
	}
	path := strings.TrimSpace(matches[len(matches)-1][1])
	sum := map[string]any{"saved": true, "implant": path}
	if fi, err := os.Stat(path); err == nil && fi.Mode().IsRegular() {
		sum["bytes"] = fi.Size()
	}
	return ParseOutput{Summary: sum,
		Note: "the implant artifact stays in the working directory; its contents are never read or returned"}
}

// --- osv (delegated) ---

func parseOSV(out string) ParseOutput {
	var m map[string]any
	if json.Unmarshal([]byte(out), &m) != nil {
		return ParseOutput{Summary: map[string]any{}}
	}
	return ParseOutput{Summary: m}
}

func joinNote(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	default:
		return a + "; " + b
	}
}
