package server

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/knowledge"
)

func (s *Server) initKnowledge() {
	root := filepath.Join(filepath.Dir(s.skillDir), "wordlists", "aboutsecurity")
	if dir := os.Getenv("ARTEX_SECLISTS_DIR"); dir != "" {
		root = filepath.Join(dir, "aboutsecurity")
	} else if info, err := os.Stat("/opt/seclists/aboutsecurity"); err == nil && info.IsDir() {
		root = "/opt/seclists/aboutsecurity"
	}
	l, err := knowledge.Load(s.skillDir, root)
	if err != nil {
		log.Printf("[knowledge] library not loaded: %v", err)
		return
	}
	s.knowledge = l
	agent.SetKnowledgeLibrary(l)
	log.Printf("[knowledge] loaded: %v", l.Stats())
}

func (s *Server) knowledgeStats(w http.ResponseWriter, r *http.Request) {
	if s.knowledge == nil {
		writeErr(w, 503, "knowledge library unavailable")
		return
	}
	writeJSON(w, 200, map[string]any{"source": "AboutSecurity", "counts": s.knowledge.Stats(), "autonomous_matching": true})
}

func (s *Server) knowledgeSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, offset := 20, 0
	for name, dst := range map[string]*int{"limit": &limit, "offset": &offset} {
		if q.Get(name) != "" {
			n, err := strconv.Atoi(q.Get(name))
			if err != nil {
				writeErr(w, 400, "invalid "+name)
				return
			}
			*dst = n
		}
	}
	result, err := s.knowledge.Search(r.Context(), r.PathValue("kind"), knowledge.Filters{
		Query: q.Get("query"), Category: q.Get("category"), Product: q.Get("product"),
		CVE: q.Get("cve"), ID: q.Get("id"), Severity: q.Get("severity"),
		Limit: limit, Offset: offset, IncludeContent: q.Get("include_content") == "1",
	})
	if err != nil {
		if s.knowledge == nil {
			writeErr(w, 503, "knowledge library unavailable")
		} else {
			writeErr(w, 400, err.Error())
		}
		return
	}
	writeJSON(w, 200, result)
}

func (s *Server) taskKnowledge(w http.ResponseWriter, r *http.Request) {
	if s.knowledge == nil {
		writeErr(w, 503, "knowledge library unavailable")
		return
	}
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid task id")
		return
	}
	if s.m.Assets() == nil {
		writeErr(w, 503, "asset store unavailable")
		return
	}
	assets, _, err := s.m.Assets().CVEMatchInput(id)
	if err != nil {
		writeErr(w, 500, "cannot read task fingerprints")
		return
	}
	leads := s.knowledge.MatchAssets(assets, 100)
	writeJSON(w, 200, map[string]any{"count": len(leads), "assets_seen": len(assets), "matches": leads,
		"note": "Automatic fingerprint leads only; review affected versions and preconditions. No PoC execution."})
}

func (s *Server) seedAboutSecurity() {
	if s.knowledge == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "aboutsecurity_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tx, err := s.m.pg.Begin()
	if err != nil {
		log.Printf("[knowledge] bindings: %v", err)
		return
	}
	defer tx.Rollback()
	for _, key := range []string{"vuln_lookup", "payload_lookup", "wordlist_lookup"} {
		_, err = tx.Exec(`UPDATE tools SET agents=(SELECT COALESCE(jsonb_agg(key ORDER BY id),'[]'::jsonb) FROM agents), enabled=true, deferred=false WHERE key=$1`, key)
		if err != nil {
			log.Printf("[knowledge] tools: %v", err)
			return
		}
	}
	for _, name := range []string{"vuln-knowledge", "payload-library", "wordlist-library"} {
		_, err = tx.Exec(`INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled)
SELECT id,$1,true FROM agents ON CONFLICT(agent_id,skill_name) DO UPDATE SET enabled=true`, name)
		if err != nil {
			log.Printf("[knowledge] skills: %v", err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		log.Printf("[knowledge] bindings commit: %v", err)
		return
	}
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[knowledge] seed flag: %v", err)
		return
	}
	counts, _ := json.Marshal(s.knowledge.Stats())
	log.Printf("[knowledge] enabled 3 lookup tools and 3 skills for every agent; counts=%s", counts)
}
