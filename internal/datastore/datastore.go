package datastore

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/rodela-ai/rodelacheck/data"
	"github.com/rodela-ai/rodelacheck/internal/algorithm"
)

const (
	DefaultURL   = "https://github.com/rodela-ai/rprs-catalog/releases/latest/download/rprs-catalog-data.tar.gz"
	ManifestName = "MANIFEST.yaml"
	maxDownload  = 64 << 20
	maxFileSize  = 8 << 20
	maxFileCount = 256
	cacheEnv     = "RODELACHECK_CACHE"
)

type Manifest struct {
	Version        string            `yaml:"version"`
	CatalogVersion int               `yaml:"catalog_version"`
	Files          map[string]string `yaml:"files"`
}

type Store struct {
	FS      fs.FS
	Source  string
	Dir     string
	Version string
}

func CacheDir() (string, error) {
	if value := strings.TrimSpace(os.Getenv(cacheEnv)); value != "" {
		return value, nil
	}
	root, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(root, "rodelacheck", "data"), nil
}

func Open(explicit string) (Store, error) {
	if explicit != "" {
		return openDir(explicit, "path")
	}
	if dir, err := CacheDir(); err == nil {
		if store, err := openDir(dir, "cache"); err == nil {
			if _, err := Verify(store); err == nil {
				return store, nil
			}
		}
	}
	return openFS(data.FS, "embedded", "")
}

func Embedded() (Store, error) {
	return openFS(data.FS, "embedded", "")
}

func openFS(fsys fs.FS, source, dir string) (Store, error) {
	manifest, err := readManifest(fsys)
	if err != nil {
		return Store{}, err
	}
	return Store{FS: fsys, Source: source, Dir: dir, Version: manifest.Version}, nil
}

func openDir(dir, source string) (Store, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return Store{}, err
	}
	if !info.IsDir() {
		return Store{}, fmt.Errorf("%s: not a directory", dir)
	}
	return openFS(os.DirFS(dir), source, dir)
}

func readManifest(fsys fs.FS) (Manifest, error) {
	content, err := readLimited(fsys, ManifestName)
	if err != nil {
		return Manifest{}, fmt.Errorf("data manifest: %w", err)
	}
	var manifest Manifest
	decoder := yaml.NewDecoder(bytes.NewReader(content))
	decoder.KnownFields(true)
	if err := decoder.Decode(&manifest); err != nil {
		return Manifest{}, fmt.Errorf("data manifest: %w", err)
	}
	if strings.TrimSpace(manifest.Version) == "" {
		return Manifest{}, fmt.Errorf("data manifest: empty version")
	}
	if manifest.CatalogVersion <= 0 {
		return Manifest{}, fmt.Errorf("data manifest: invalid catalog version")
	}
	if len(manifest.Files) == 0 {
		return Manifest{}, fmt.Errorf("data manifest: no files")
	}
	for _, required := range []string{"VERSION", "algorithms.yaml"} {
		if _, ok := manifest.Files[required]; !ok {
			return Manifest{}, fmt.Errorf("data manifest: missing %s", required)
		}
	}
	return manifest, nil
}

func Verify(store Store) (Manifest, error) {
	manifest, err := readManifest(store.FS)
	if err != nil {
		return Manifest{}, err
	}
	for name, want := range manifest.Files {
		if !safeName(name) {
			return Manifest{}, fmt.Errorf("data manifest: unsafe path %q", name)
		}
		content, err := readLimited(store.FS, name)
		if err != nil {
			return Manifest{}, fmt.Errorf("data manifest: %s: %w", name, err)
		}
		sum := sha256.Sum256(content)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), want) {
			return Manifest{}, fmt.Errorf("data manifest: checksum mismatch for %s", name)
		}
	}
	version, err := fs.ReadFile(store.FS, "VERSION")
	if err != nil {
		return Manifest{}, fmt.Errorf("data manifest: VERSION: %w", err)
	}
	if strings.TrimSpace(string(version)) != manifest.Version {
		return Manifest{}, fmt.Errorf("data manifest: VERSION does not match manifest version")
	}
	if err := fs.WalkDir(store.FS, "patterns", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".yaml") {
			return nil
		}
		if _, ok := manifest.Files[name]; !ok {
			return fmt.Errorf("data manifest: missing checksum for %s", name)
		}
		return nil
	}); err != nil {
		return Manifest{}, err
	}
	catalog, err := algorithm.LoadCatalogFS(store.FS, "algorithms.yaml")
	if err != nil {
		return Manifest{}, err
	}
	if catalog.Version != manifest.CatalogVersion {
		return Manifest{}, fmt.Errorf("data manifest: catalog version does not match")
	}
	if _, err := algorithm.LoadPatternsFS(store.FS, "patterns", catalog); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func Info(store Store) (Manifest, error) {
	manifest, err := readManifest(store.FS)
	if err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}

func Update(url, expectedSHA256 string) (Store, error) {
	if strings.TrimSpace(url) == "" {
		url = DefaultURL
	}
	payload, err := fetch(url)
	if err != nil {
		return Store{}, err
	}
	if strings.TrimSpace(expectedSHA256) != "" {
		sum := sha256.Sum256(payload)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(expectedSHA256)) {
			return Store{}, fmt.Errorf("data archive checksum mismatch")
		}
	}
	cache, err := CacheDir()
	if err != nil {
		return Store{}, err
	}
	if err := os.MkdirAll(filepath.Dir(cache), 0o755); err != nil {
		return Store{}, err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(cache), ".data-*")
	if err != nil {
		return Store{}, err
	}
	defer os.RemoveAll(tmp)
	if err := extractTarGz(bytes.NewReader(payload), tmp); err != nil {
		return Store{}, err
	}
	root, err := findDataRoot(tmp)
	if err != nil {
		return Store{}, err
	}
	store, err := openDir(root, "cache")
	if err != nil {
		return Store{}, err
	}
	if _, err := Verify(store); err != nil {
		return Store{}, err
	}
	if err := replaceDir(root, cache); err != nil {
		return Store{}, err
	}
	return openDir(cache, "cache")
}

func fetch(url string) ([]byte, error) {
	url = strings.TrimSpace(url)
	if strings.HasPrefix(url, "file://") {
		return readLocalFile(strings.TrimPrefix(url, "file://"))
	}
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		if info, err := os.Stat(url); err == nil && !info.IsDir() {
			return readLocalFile(url)
		}
		return nil, fmt.Errorf("unsupported data URL %q", url)
	}
	client := &http.Client{Timeout: 60 * time.Second}
	response, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download data: HTTP %d", response.StatusCode)
	}
	limited := io.LimitReader(response.Body, maxDownload+1)
	payload, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if len(payload) > maxDownload {
		return nil, fmt.Errorf("data archive exceeds %d bytes", maxDownload)
	}
	return payload, nil
}

func extractTarGz(reader io.Reader, dest string) error {
	gzipReader, err := gzip.NewReader(reader)
	if err != nil {
		return fmt.Errorf("data archive: %w", err)
	}
	defer gzipReader.Close()
	tarReader := tar.NewReader(gzipReader)
	seen := 0
	total := int64(0)
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("data archive: %w", err)
		}
		name := path.Clean(header.Name)
		if name == "." || !safeName(name) {
			return fmt.Errorf("data archive: unsafe path %q", header.Name)
		}
		seen++
		if seen > maxFileCount {
			return fmt.Errorf("data archive: too many entries")
		}
		switch header.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(filepath.Join(dest, filepath.FromSlash(name)), 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if header.Size < 0 || header.Size > maxFileSize {
				return fmt.Errorf("data archive: %s is too large", name)
			}
			total += header.Size
			if total > maxDownload {
				return fmt.Errorf("data archive: uncompressed size exceeds %d bytes", maxDownload)
			}
			target := filepath.Join(dest, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			file, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
			if err != nil {
				return err
			}
			if _, err := io.Copy(file, io.LimitReader(tarReader, header.Size)); err != nil {
				file.Close()
				return err
			}
			if err := file.Close(); err != nil {
				return err
			}
		default:
			return fmt.Errorf("data archive: unsupported entry %q", name)
		}
	}
	return nil
}

func findDataRoot(dir string) (string, error) {
	if exists(filepath.Join(dir, ManifestName)) && exists(filepath.Join(dir, "algorithms.yaml")) {
		return dir, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var candidates []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		candidate := filepath.Join(dir, entry.Name())
		if exists(filepath.Join(candidate, ManifestName)) && exists(filepath.Join(candidate, "algorithms.yaml")) {
			candidates = append(candidates, candidate)
		}
	}
	if len(candidates) != 1 {
		return "", fmt.Errorf("data archive must contain one data root")
	}
	return candidates[0], nil
}

func replaceDir(source, target string) error {
	old := target + ".old"
	if err := os.RemoveAll(old); err != nil {
		return err
	}
	if anyExists(target) {
		if err := os.Rename(target, old); err != nil {
			return err
		}
	}
	if err := os.Rename(source, target); err != nil {
		_ = os.Rename(old, target)
		return err
	}
	return os.RemoveAll(old)
}

func safeName(name string) bool {
	if name == "" || path.IsAbs(name) || strings.Contains(name, "\\") || strings.Contains(name, ":") {
		return false
	}
	clean := path.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return false
	}
	for _, segment := range strings.Split(clean, "/") {
		if segment == "" || strings.HasSuffix(segment, ".") || strings.HasSuffix(segment, " ") {
			return false
		}
		base := strings.ToUpper(strings.TrimSuffix(segment, "."))
		base = strings.SplitN(base, ".", 2)[0]
		switch base {
		case "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9":
			return false
		}
	}
	return true
}

func anyExists(name string) bool {
	_, err := os.Stat(name)
	return err == nil
}

func exists(name string) bool {
	info, err := os.Stat(name)
	return err == nil && !info.IsDir()
}

func readLimited(fsys fs.FS, name string) ([]byte, error) {
	info, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxFileSize {
		return nil, fmt.Errorf("file exceeds %d bytes", maxFileSize)
	}
	return fs.ReadFile(fsys, name)
}

func readLocalFile(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if info.Size() > maxDownload {
		return nil, fmt.Errorf("data archive exceeds %d bytes", maxDownload)
	}
	return os.ReadFile(name)
}

// CacheStatus reports whether a usable cache exists without modifying it.
func CacheStatus() string {
	dir, err := CacheDir()
	if err != nil {
		return "unavailable: " + err.Error()
	}
	store, err := openDir(dir, "cache")
	if err != nil {
		return "empty"
	}
	if _, err := Verify(store); err != nil {
		return "invalid: " + err.Error()
	}
	return dir
}
