package knowledge

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/cvekb"
)

func fixture(t *testing.T) *Library {
	t.Helper()
	base := t.TempDir()
	files := map[string]string{
		"skills/vuln-knowledge/references/middleware/zabbix/CVE-2022-23131.md": "---\nid: CVE-2022-23131\ntitle: Zabbix SSO issue\nproduct: zabbix\nvendor: Zabbix\nversion_affected: 5.4.0 - 5.4.8\nseverity: CRITICAL\ntags: [sso, auth_bypass]\nfingerprint: [Zabbix]\n---\nReference only.\n",
		"skills/payload-library/references/xss/sample.txt":                     "<test>\n",
		"skills/payload-library/references/xss/_meta.yaml":                     "description: XSS probes\ntags: xss,reflection\nfiles:\n- name: sample.txt\n  description: HTML reflection marker\n  usage: Nonexecuting marker\n  tags: html\n",
		"wordlists/aboutsecurity/port/mysql/user.txt":                          "root\nadmin",
		"wordlists/aboutsecurity/port/mysql/_meta.yaml":                        "description: MySQL defaults\ntags: mysql,3306\nfiles:\n- name: user.txt\n  description: MySQL usernames\n  usage: Authorized credential tests\n  tags: username\n",
	}
	for name, content := range files {
		p := filepath.Join(base, name)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	l, err := Load(filepath.Join(base, "skills"), filepath.Join(base, "wordlists", "aboutsecurity"))
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestSearchAndMetadata(t *testing.T) {
	l := fixture(t)
	for _, tc := range []struct {
		kind    string
		filters Filters
	}{
		{Vuln, Filters{CVE: "cve-2022-23131", Product: "Zabbix", Severity: "critical", IncludeBody: true}},
		{Payload, Filters{Category: "xss", Keyword: "html", IncludeContent: true}},
		{Wordlist, Filters{Category: "port/mysql", Query: "username", IncludeContent: true}},
	} {
		r, err := l.Search(context.Background(), tc.kind, tc.filters)
		if err != nil || r.Total != 1 || r.Count != 1 {
			t.Fatalf("%s: %+v %v", tc.kind, r, err)
		}
		if r.Matches[0].Content == "" {
			t.Fatal("missing bounded content")
		}
	}
	r, _ := l.Search(context.Background(), Wordlist, Filters{})
	if e := r.Matches[0]; e.SecLists != "seclists:aboutsecurity/port/mysql/user.txt" || e.Lines != 2 {
		t.Fatalf("wordlist: %+v", e)
	}
}

func TestFingerprintMatchesRequireWordBoundary(t *testing.T) {
	l := fixture(t)
	for _, tc := range []struct {
		signal string
		want   int
	}{
		{"Zabbix/5.4.8", 1}, {"ZABBIX", 1}, {"notzabbix", 0}, {"zabbixother", 0}, {"", 0},
	} {
		leads := l.MatchAssets([]cvekb.Asset{{ID: 42, Technologies: []string{tc.signal}}}, 20)
		if len(leads) != tc.want {
			t.Fatalf("%q: %d leads", tc.signal, len(leads))
		}
		if len(leads) > 0 && (leads[0].Status != "review" || leads[0].AssetID != 42) {
			t.Fatal("lead must remain review")
		}
	}
}

func TestPaginationValidationAndCancellation(t *testing.T) {
	l := fixture(t)
	r, err := l.Search(context.Background(), Vuln, Filters{Offset: 1})
	if err != nil || r.Total != 1 || r.Count != 0 {
		t.Fatalf("pagination: %+v %v", r, err)
	}
	for _, f := range []Filters{{Offset: -1}, {Query: strings.Repeat("a", 1025)}} {
		if _, err := l.Search(context.Background(), Vuln, f); err == nil {
			t.Fatal("invalid filter accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := l.Search(ctx, Vuln, Filters{}); err == nil {
		t.Fatal("cancellation ignored")
	}
	if _, err := l.Search(context.Background(), "unknown", Filters{}); err == nil {
		t.Fatal("unknown kind accepted")
	}
	var missing *Library
	if _, err := missing.Search(context.Background(), Vuln, Filters{}); err != ErrUnavailable {
		t.Fatal(err)
	}
}

func TestContentConfinementAndUTF8Clipping(t *testing.T) {
	l := fixture(t)
	if _, _, err := l.Content(Payload, "../../../../etc/passwd"); err == nil {
		t.Fatal("traversal accepted")
	}
	p := filepath.Join(l.roots[Payload], "xss", "sample.txt")
	if err := os.WriteFile(p, []byte(strings.Repeat("字", 10000)), 0600); err != nil {
		t.Fatal(err)
	}
	content, truncated, err := l.Content(Payload, "xss/sample.txt")
	if err != nil || !truncated || len(content) > maxContentBytes || strings.ContainsRune(content, '\uFFFD') {
		t.Fatalf("clip: %d %v %v", len(content), truncated, err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(l.roots[Payload], "xss", "outside.txt")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := l.Content(Payload, "xss/outside.txt"); err == nil {
		t.Fatal("symlink escape accepted")
	}
	if _, err := Load(filepath.Dir(filepath.Dir(l.roots[Payload])), l.roots[Wordlist]); err == nil || !strings.Contains(err.Error(), "symlink not allowed") {
		t.Fatalf("expected symlink rejection, got %v", err)
	}
}

func TestFrontmatterCannotOverrideLibraryPaths(t *testing.T) {
	l := fixture(t)
	rel := "middleware/zabbix/CVE-2022-23131.md"
	file := filepath.Join(l.roots[Vuln], filepath.FromSlash(rel))
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw = []byte(strings.Replace(string(raw), "severity: CRITICAL", "severity: CRITICAL\npath: /etc/passwd\nrelativepath: ../../etc/passwd\nkind: wordlist\nseclists: seclists:outside", 1))
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(filepath.Dir(filepath.Dir(l.roots[Vuln])), l.roots[Wordlist])
	if err != nil {
		t.Fatal(err)
	}
	result, err := loaded.Search(context.Background(), Vuln, Filters{ID: "CVE-2022-23131", IncludeBody: true})
	if err != nil || result.Count != 1 {
		t.Fatalf("metadata lookup: %+v %v", result, err)
	}
	entry := result.Matches[0]
	if entry.Path != file || entry.RelativePath != rel || entry.Kind != Vuln || entry.SecLists != "" || !strings.Contains(entry.Content, "Reference only.") {
		t.Fatalf("technical fields overridden: %+v", entry)
	}
}

func TestBundledLibrary(t *testing.T) {
	l, err := Load("../skills", "../wordlists/aboutsecurity")
	if err != nil {
		t.Fatal(err)
	}
	for kind, want := range map[string]int{Vuln: 664, Payload: 69, Wordlist: 237} {
		if got := l.Stats()[kind]["total"]; got != want {
			t.Fatalf("%s: %d, want %d", kind, got, want)
		}
	}
	r, err := l.Search(context.Background(), Vuln, Filters{Product: "zabbix", IncludeBody: true})
	if err != nil || r.Count == 0 || r.Matches[0].Content == "" {
		t.Fatalf("real lookup: %+v %v", r, err)
	}
	r, err = l.Search(context.Background(), Wordlist, Filters{Category: "port/mysql"})
	if err != nil || r.Count != 2 {
		t.Fatalf("real dictionaries: %+v %v", r, err)
	}
}
