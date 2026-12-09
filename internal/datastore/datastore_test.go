package datastore

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func copyFS(t *testing.T, src fs.FS) string {
	t.Helper()
	dir := t.TempDir()
	err := fs.WalkDir(src, ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		target := filepath.Join(dir, filepath.FromSlash(path))
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		content, err := fs.ReadFile(src, path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, content, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func makeArchive(t *testing.T, root string) string {
	t.Helper()
	var buf bytes.Buffer
	gzipWriter := gzip.NewWriter(&buf)
	tarWriter := tar.NewWriter(gzipWriter)
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		relative, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		header := &tar.Header{Name: filepath.ToSlash(relative), Mode: 0o644, Size: info.Size(), Typeflag: tar.TypeReg}
		if err := tarWriter.WriteHeader(header); err != nil {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, err = tarWriter.Write(content)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "data.tar.gz")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEmbeddedStore(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if store.Source != "embedded" {
		t.Fatalf("unexpected source: %s", store.Source)
	}
	manifest, err := Verify(store)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version == "" || len(manifest.Files) < 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
}

func TestExplicitStore(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	explicit, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if explicit.Source != "path" || explicit.Dir != dir {
		t.Fatalf("unexpected explicit store: %+v", explicit)
	}
	if _, err := Verify(explicit); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateFromLocalArchiveAndOfflineFallback(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	embedded, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	archive := makeArchive(t, copyFS(t, embedded.FS))
	store, err := Update("file://"+archive, "")
	if err != nil {
		t.Fatal(err)
	}
	if store.Source != "cache" || store.Version != "0.1.1" {
		t.Fatalf("unexpected updated store: %+v", store)
	}
	active, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if active.Source != "cache" {
		t.Fatalf("cache was not used: %+v", active)
	}
	if _, err := Verify(active); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(active.Dir); err != nil {
		t.Fatal(err)
	}
	fallback, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Source != "embedded" {
		t.Fatalf("missing cache did not fall back: %+v", fallback)
	}
}

func TestUpdateRejectsChecksum(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	embedded, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	archive := makeArchive(t, copyFS(t, embedded.FS))
	if _, err := Update("file://"+archive, "0000"); err == nil {
		t.Fatal("expected checksum failure")
	}
	active, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if active.Source != "embedded" {
		t.Fatalf("failed update must not populate cache: %+v", active)
	}
}

func TestVerifyRejectsCorruption(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	if err := os.WriteFile(filepath.Join(dir, "algorithms.yaml"), []byte("corrupt: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	corrupt, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(corrupt); err == nil {
		t.Fatal("expected corruption failure")
	}
}

func TestUpdateRejectsUnsafeArchive(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	var buf bytes.Buffer
	gzipWriter := gzip.NewWriter(&buf)
	tarWriter := tar.NewWriter(gzipWriter)
	content := []byte("evil")
	if err := tarWriter.WriteHeader(&tar.Header{Name: "../evil", Mode: 0o644, Size: int64(len(content)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tarWriter.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "evil.tar.gz")
	if err := os.WriteFile(archive, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Update("file://"+archive, ""); err == nil {
		t.Fatal("expected traversal rejection")
	}
}

func TestInvalidCacheFallsBackToEmbedded(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	embedded, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	archive := makeArchive(t, copyFS(t, embedded.FS))
	store, err := Update("file://"+archive, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(store.Dir, "algorithms.yaml"), []byte("corrupt: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fallback, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if fallback.Source != "embedded" {
		t.Fatalf("invalid cache must fall back: %+v", fallback)
	}
}

func TestUpdateTwiceReplacesCache(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	embedded, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	archive := makeArchive(t, copyFS(t, embedded.FS))
	if _, err := Update("file://"+archive, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := Update("file://"+archive, ""); err != nil {
		t.Fatalf("second update failed: %v", err)
	}
	active, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	if active.Source != "cache" {
		t.Fatalf("unexpected source: %+v", active)
	}
}

func TestVerifyRequiresManifestCoverage(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	manifestPath := filepath.Join(dir, "MANIFEST.yaml")
	content, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(content), "\n")
	var kept []string
	for _, line := range lines {
		if strings.Contains(line, "patterns/code.yaml:") {
			continue
		}
		kept = append(kept, line)
	}
	if err := os.WriteFile(manifestPath, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	broken, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(broken); err == nil {
		t.Fatal("manifest without coverage must fail")
	}
}

func TestVerifyVersionMismatch(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	broken, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(broken); err == nil {
		t.Fatal("version mismatch must fail")
	}
}

func TestSafeNameRejectsWindowsNames(t *testing.T) {
	for _, name := range []string{"../evil", "C:/evil", "C:\\evil", "NUL", "CON.txt", "dir/COM1", "trailing."} {
		if safeName(name) {
			t.Fatalf("expected unsafe: %q", name)
		}
	}
	for _, name := range []string{"algorithms.yaml", "patterns/code.yaml", "VERSION"} {
		if !safeName(name) {
			t.Fatalf("expected safe: %q", name)
		}
	}
}

func TestVerifyCatalogVersionMismatch(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	manifestPath := filepath.Join(dir, "MANIFEST.yaml")
	content, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	content = []byte(strings.Replace(string(content), "catalog_version: 1", "catalog_version: 99", 1))
	if err := os.WriteFile(manifestPath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	broken, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(broken); err == nil {
		t.Fatal("catalog version mismatch must fail")
	}
}

func TestVerifyRequiresNestedPatternCoverage(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	if err := os.MkdirAll(filepath.Join(dir, "patterns", "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "patterns", "sub", "evil.yaml"), []byte("version: 1\npatterns: []\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	broken, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(broken); err == nil {
		t.Fatal("nested pattern without manifest entry must fail")
	}
}

func TestVerifyRequiresPositiveCatalogVersion(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	manifestPath := filepath.Join(dir, "MANIFEST.yaml")
	content, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	content = []byte(strings.Replace(string(content), "catalog_version: 1", "catalog_version: 0", 1))
	if err := os.WriteFile(manifestPath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("catalog version zero must fail")
	}
}

func TestManifestSizeLimit(t *testing.T) {
	store, err := Open("")
	if err != nil {
		t.Fatal(err)
	}
	dir := copyFS(t, store.FS)
	manifest := make([]byte, maxFileSize+1)
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.yaml"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("oversized manifest must fail")
	}
}
