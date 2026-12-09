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

	"github.com/rodela-ai/rodelacheck/internal/testdata"
)

func catalogDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := testdata.Write(dir); err != nil {
		t.Fatal(err)
	}
	return dir
}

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
		if _, err := tarWriter.Write(content); err != nil {
			return err
		}
		return nil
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

func TestOpenRequiresCatalog(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	if _, err := Open(""); err == nil {
		t.Fatal("expected missing catalog error")
	}
}

func TestExplicitStore(t *testing.T) {
	dir := catalogDir(t)
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if store.Source != "path" || store.Dir != dir {
		t.Fatalf("unexpected store: %+v", store)
	}
	manifest, err := Verify(store)
	if err != nil {
		t.Fatal(err)
	}
	if manifest.Version != "0.2.0" || len(manifest.Files) != 2 {
		t.Fatalf("unexpected manifest: %+v", manifest)
	}
}

func TestUpdateFromLocalArchiveAndOfflineCache(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	dir := catalogDir(t)
	archive := makeArchive(t, dir)
	store, err := Update("file://"+archive, "")
	if err != nil {
		t.Fatal(err)
	}
	if store.Source != "cache" || store.Version != "0.2.0" {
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
	if _, err := Open(""); err == nil {
		t.Fatal("missing cache must not fall back to an embedded catalog")
	}
}

func TestUpdateRejectsChecksum(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	archive := makeArchive(t, catalogDir(t))
	if _, err := Update("file://"+archive, "0000"); err == nil {
		t.Fatal("expected checksum failure")
	}
	if _, err := Open(""); err == nil {
		t.Fatal("failed update must not populate cache")
	}
}

func TestVerifyRejectsCorruption(t *testing.T) {
	dir := catalogDir(t)
	if err := os.WriteFile(filepath.Join(dir, "algorithms.yaml"), []byte("corrupt: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(store); err == nil {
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

func TestUpdateTwiceReplacesCache(t *testing.T) {
	t.Setenv(cacheEnv, filepath.Join(t.TempDir(), "cache"))
	archive := makeArchive(t, catalogDir(t))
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
	dir := catalogDir(t)
	manifestPath := filepath.Join(dir, "MANIFEST.yaml")
	content, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(content), "\n")
	var kept []string
	for _, line := range lines {
		if strings.Contains(line, "algorithms.yaml:") {
			continue
		}
		kept = append(kept, line)
	}
	if err := os.WriteFile(manifestPath, []byte(strings.Join(kept, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("manifest without coverage must fail")
	}
}

func TestVerifyVersionMismatch(t *testing.T) {
	dir := catalogDir(t)
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte("9.9.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(store); err == nil {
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
	dir := catalogDir(t)
	manifestPath := filepath.Join(dir, "MANIFEST.yaml")
	content, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	content = []byte(strings.Replace(string(content), "catalog_version: 1", "catalog_version: 99", 1))
	if err := os.WriteFile(manifestPath, content, 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(store); err == nil {
		t.Fatal("catalog version mismatch must fail")
	}
}

func TestManifestSizeLimit(t *testing.T) {
	dir := catalogDir(t)
	manifest := make([]byte, maxFileSize+1)
	if err := os.WriteFile(filepath.Join(dir, "MANIFEST.yaml"), manifest, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir); err == nil {
		t.Fatal("oversized manifest must fail")
	}
}
