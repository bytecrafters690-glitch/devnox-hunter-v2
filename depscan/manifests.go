package depscan

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Manifest is one dependency manifest or lockfile found under a scan root.
type Manifest struct {
	// Path is relative to the scanned root and always slash-separated, so the
	// value is stable across operating systems.
	Path string
	// Ecosystem is the OSV ecosystem name the file belongs to.
	Ecosystem string
	// Lockfile is true for resolved lockfiles, false for manifests the
	// scanner resolves from declared ranges.
	Lockfile bool
}

// ManifestReport is the result of DiscoverManifests.
type ManifestReport struct {
	Manifests []Manifest
	// Truncated is true when the file cap or manifest cap was reached; the
	// list is then a prefix in walk order.
	Truncated bool
	// Skipped counts entries that could not be inspected (permissions,
	// disappearing files). Discovery is best-effort and never fails a scan.
	Skipped int
}

const (
	// manifestMaxFiles bounds the directory entries inspected in one discovery
	// walk.
	manifestMaxFiles = 200_000
	// manifestMaxResults bounds the manifests returned.
	manifestMaxResults = 5_000
)

type manifestKind struct {
	ecosystem string
	lockfile  bool
}

// manifestNames lists the manifest and lockfile names OSV-Scanner resolves.
// It is deliberately conservative: discovery reports coverage and separates
// "nothing to scan" from "nothing found", while the scanner itself decides
// what it can parse.
var manifestNames = map[string]manifestKind{
	"package-lock.json":   {"npm", true},
	"npm-shrinkwrap.json": {"npm", true},
	"yarn.lock":           {"npm", true},
	"pnpm-lock.yaml":      {"npm", true},
	"package.json":        {"npm", false},

	"go.mod": {"Go", false},
	"go.sum": {"Go", true},

	"pipfile":      {"PyPI", false},
	"pipfile.lock": {"PyPI", true},
	"poetry.lock":  {"PyPI", true},
	"uv.lock":      {"PyPI", true},
	"pylock.toml":  {"PyPI", true},

	"gemfile":      {"RubyGems", false},
	"gemfile.lock": {"RubyGems", true},

	"cargo.toml": {"crates.io", false},
	"cargo.lock": {"crates.io", true},

	"composer.json": {"Packagist", false},
	"composer.lock": {"Packagist", true},

	"pom.xml":         {"Maven", false},
	"gradle.lockfile": {"Maven", true},

	"packages.lock.json":  {"NuGet", true},
	"packages.config":     {"NuGet", false},
	"project.assets.json": {"NuGet", true},

	"pubspec.yaml": {"Pub", false},
	"pubspec.lock": {"Pub", true},

	"mix.lock":             {"Hex", true},
	"package.resolved":     {"SwiftURL", true},
	"conan.lock":           {"ConanCenter", true},
	"cabal.project.freeze": {"Hackage", true},
	"stack.yaml.lock":      {"Hackage", true},
}

// requirementFilePrefixes covers the common requirements*.txt naming without
// accepting every text file.
var requirementFilePrefixes = []string{"requirements", "requirements-dev", "requirements-prod"}

// manifestSkipDirs are dependency stores and VCS metadata: their manifests
// describe other projects, not the one being scanned.
var manifestSkipDirs = map[string]bool{
	".git": true, ".hg": true, ".svn": true,
	"node_modules": true, "bower_components": true,
	".venv": true, "venv": true, "__pycache__": true,
	".next": true, ".nuxt": true, ".cache": true,
	".gradle": true, ".m2": true,
	"vendor": true,
}

// DiscoverManifests walks dir and lists recognized dependency manifests and
// lockfiles. It never follows directory symlinks and never fails a scan:
// unreadable entries are counted in Skipped. The result is sorted by path.
func DiscoverManifests(dir string) (ManifestReport, error) {
	var rep ManifestReport
	root, err := filepath.Abs(dir)
	if err != nil {
		return rep, fmt.Errorf("scan root %q: %w", dir, err)
	}
	fi, err := os.Stat(root)
	if err != nil {
		return rep, fmt.Errorf("scan root %q: %w", root, err)
	}
	if !fi.IsDir() {
		return rep, fmt.Errorf("scan root %q is not a directory", root)
	}

	files := 0
	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			rep.Skipped++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if path != root && manifestSkipDirs[strings.ToLower(d.Name())] {
				return fs.SkipDir
			}
			return nil
		}
		files++
		if files > manifestMaxFiles {
			rep.Truncated = true
			return fs.SkipAll
		}
		if !d.Type().IsRegular() {
			return nil
		}
		kind, ok := classifyManifest(d.Name())
		if !ok {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return nil
		}
		rep.Manifests = append(rep.Manifests, Manifest{
			Path:      filepath.ToSlash(rel),
			Ecosystem: kind.ecosystem,
			Lockfile:  kind.lockfile,
		})
		if len(rep.Manifests) >= manifestMaxResults {
			rep.Truncated = true
			return fs.SkipAll
		}
		return nil
	})
	if walkErr != nil {
		return rep, fmt.Errorf("walk %q: %w", root, walkErr)
	}
	sort.Slice(rep.Manifests, func(i, j int) bool { return rep.Manifests[i].Path < rep.Manifests[j].Path })
	return rep, nil
}

// classifyManifest maps a file name to its ecosystem. Names are compared
// case-insensitively because Windows and case-insensitive checkouts exist.
func classifyManifest(name string) (manifestKind, bool) {
	lower := strings.ToLower(name)
	if kind, ok := manifestNames[lower]; ok {
		return kind, true
	}
	if strings.HasSuffix(lower, ".txt") {
		for _, prefix := range requirementFilePrefixes {
			if strings.HasPrefix(lower, prefix) {
				return manifestKind{ecosystem: "PyPI", lockfile: false}, true
			}
		}
	}
	return manifestKind{}, false
}

// IsKnownManifestName reports whether base is a manifest name the scanner is
// known to resolve. It is used to tell "scanned a lockfile, found nothing"
// apart from "the file was not something we can scan".
func IsKnownManifestName(base string) bool {
	_, ok := classifyManifest(base)
	return ok
}
