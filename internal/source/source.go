package source

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

type FileRef struct {
	Path string
	Size int64
}

type Source interface {
	List(ctx context.Context) ([]FileRef, error)
	Read(ctx context.Context, path string) ([]byte, error)
	Close() error
}

// Revisioned is implemented by sources that can identify a Git revision.
// It is optional so directory scans remain valid.
type Revisioned interface {
	Revision() (commit, subject string)
}

var defaultSkipDirs = map[string]bool{
	".git":         true,
	".opencode":    true,
	".idea":        true,
	".vscode":      true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"bin":          true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
	"target":       true,
	"build":        true,
	".next":        true,
	".cache":       true,
}

type Dir struct {
	root string
	refs []FileRef
}

func NewDir(root string) (*Dir, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, &os.PathError{Op: "scan", Path: abs, Err: os.ErrInvalid}
	}
	d := &Dir{root: abs}
	err = filepath.WalkDir(abs, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			if path == abs {
				return nil
			}
			if defaultSkipDirs[entry.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.Type().IsRegular() {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(abs, path)
		if err != nil {
			return nil
		}
		d.refs = append(d.refs, FileRef{Path: filepath.ToSlash(rel), Size: info.Size()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(d.refs, func(i, j int) bool { return d.refs[i].Path < d.refs[j].Path })
	return d, nil
}

func (d *Dir) List(ctx context.Context) ([]FileRef, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return d.refs, nil
}

func (d *Dir) Read(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return os.ReadFile(filepath.Join(d.root, filepath.FromSlash(path)))
}

func (d *Dir) Close() error { return nil }

func IsGitRepo(root string) bool {
	if !GitAvailable() {
		return false
	}
	out, err := gitOutput(root, "rev-parse", "--is-inside-work-tree")
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func cleanRel(value string) string {
	value = filepath.ToSlash(value)
	value = strings.TrimPrefix(value, "./")
	return value
}
