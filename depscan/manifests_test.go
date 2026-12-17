package depscan

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDiscoverManifests(t *testing.T) {
	root := t.TempDir()
	files := []string{
		"package.json",
		"go.mod",
		"requirements-dev.txt",
		"services/api/package-lock.json",
		"node_modules/dep/package.json",
		"vendor/go.mod",
		".git/modules/x/go.mod",
		"README.md",
	}
	for _, rel := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	rep, err := DiscoverManifests(root)
	if err != nil {
		t.Fatalf("DiscoverManifests: %v", err)
	}
	if rep.Truncated {
		t.Fatal("small tree must not be truncated")
	}
	want := []Manifest{
		{Path: "go.mod", Ecosystem: "Go", Lockfile: false},
		{Path: "package.json", Ecosystem: "npm", Lockfile: false},
		{Path: "requirements-dev.txt", Ecosystem: "PyPI", Lockfile: false},
		{Path: "services/api/package-lock.json", Ecosystem: "npm", Lockfile: true},
	}
	if len(rep.Manifests) != len(want) {
		t.Fatalf("manifests: got %+v, want %+v", rep.Manifests, want)
	}
	for i := range want {
		if rep.Manifests[i] != want[i] {
			t.Fatalf("manifest %d: got %+v, want %+v", i, rep.Manifests[i], want[i])
		}
	}
}

func TestDiscoverManifestsRejectsBadRoot(t *testing.T) {
	if _, err := DiscoverManifests(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("expected an error for a missing directory")
	}
	f := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(f, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := DiscoverManifests(f); err == nil {
		t.Fatal("expected an error for a file")
	}
}

func TestIsKnownManifestName(t *testing.T) {
	cases := map[string]bool{
		"package-lock.json": true,
		"Pipfile.lock":      true,
		"requirements.txt":  true,
		"REQUIREMENTS.TXT":  true,
		"notes.txt":         false,
		"setup.py":          false,
	}
	for name, want := range cases {
		if got := IsKnownManifestName(name); got != want {
			t.Fatalf("%s: got %v, want %v", name, got, want)
		}
	}
}
