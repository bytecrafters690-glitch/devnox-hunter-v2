package server

import (
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/knowledge"
)

func TestKnowledgeAPI(t *testing.T) {
	l, err := knowledge.Load("../skills", "../wordlists/aboutsecurity")
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{knowledge: l}
	stats := httptest.NewRecorder()
	s.knowledgeStats(stats, httptest.NewRequest("GET", "/api/knowledge", nil))
	if stats.Code != 200 {
		t.Fatal(stats.Code)
	}
	for _, tc := range []struct {
		kind, query   string
		status, count int
	}{
		{"vuln", "?product=zabbix&limit=20", 200, 4},
		{"wordlist", "?category=port/mysql", 200, 2},
		{"payload", "?category=sqli&limit=1", 200, 1},
		{"vuln", "?id=CVE-2022-23131&include_content=1", 200, 1},
		{"payload", "?id=../../etc/passwd&include_content=1", 200, 0},
		{"unknown", "", 400, 0},
		{"vuln", "?offset=-1", 400, 0},
		{"vuln", "?limit=abc", 400, 0},
	} {
		r := httptest.NewRequest("GET", "/api/knowledge/"+tc.kind+tc.query, nil)
		r.SetPathValue("kind", tc.kind)
		w := httptest.NewRecorder()
		s.knowledgeSearch(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s: %d %s", tc.query, w.Code, w.Body.String())
		}
		if w.Code == 200 {
			var result knowledge.Result
			if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
				t.Fatal(err)
			}
			if result.Count != tc.count {
				t.Fatalf("%s: %d", tc.query, result.Count)
			}
			if tc.query == "?id=CVE-2022-23131&include_content=1" && result.Matches[0].Content == "" {
				t.Fatal("missing body")
			}
		}
	}
}

func TestKnowledgeAPIUnavailable(t *testing.T) {
	s := &Server{}
	r := httptest.NewRequest("GET", "/api/knowledge/vuln", nil)
	r.SetPathValue("kind", "vuln")
	w := httptest.NewRecorder()
	s.knowledgeSearch(w, r)
	if w.Code != 503 {
		t.Fatal(w.Code)
	}
}
