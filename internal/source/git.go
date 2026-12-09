package source

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
)

type Git struct {
	root     string
	commit   string
	worktree bool
	subject  string
	refs     []FileRef
	batch    *batchReader
	mu       sync.Mutex
}

func GitAvailable() bool {
	_, err := exec.LookPath("git")
	return err == nil
}

func NewGitWorktree(root string, all bool) (*Git, error) {
	top, err := gitToplevel(root)
	if err != nil {
		return nil, err
	}
	prefix, err := gitPrefix(root)
	if err != nil {
		return nil, err
	}
	args := []string{"ls-files", "-z", "--cached", "--full-name"}
	if all {
		args = append(args, "--others", "--exclude-standard")
	}
	out, err := gitOutput(top, args...)
	if err != nil {
		return nil, err
	}
	var refs []FileRef
	for _, rel := range splitNul(out) {
		if rel == "" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(rel, prefix) {
			continue
		}
		info, err := os.Lstat(filepath.Join(top, filepath.FromSlash(rel)))
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		refs = append(refs, FileRef{Path: rel, Size: info.Size()})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	commit, subject := gitHead(top)
	return &Git{root: top, commit: commit, worktree: true, subject: subject, refs: refs}, nil
}

func NewGitRev(root, rev string) (*Git, error) {
	top, err := gitToplevel(root)
	if err != nil {
		return nil, err
	}
	commit, err := gitOutput(top, "rev-parse", "--verify", rev+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve revision %q: %w", rev, err)
	}
	commitID := strings.TrimSpace(string(commit))
	out, err := gitOutput(top, "ls-tree", "-r", "-l", "-z", commitID)
	if err != nil {
		return nil, err
	}
	prefix, err := gitPrefix(root)
	if err != nil {
		return nil, err
	}
	refs := filterPrefix(parseLsTree(out), prefix)
	return &Git{root: top, commit: commitID, subject: gitSubject(top, commitID), refs: refs}, nil
}

func NewGitDiff(root, base, head string, tripleDot bool) (*Git, error) {
	top, err := gitToplevel(root)
	if err != nil {
		return nil, err
	}
	baseID, err := gitOutput(top, "rev-parse", "--verify", base+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve base %q: %w", base, err)
	}
	headID, err := gitOutput(top, "rev-parse", "--verify", head+"^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve head %q: %w", head, err)
	}
	baseCommit := strings.TrimSpace(string(baseID))
	headCommit := strings.TrimSpace(string(headID))
	if tripleDot {
		mergeBase, err := gitOutput(top, "merge-base", baseCommit, headCommit)
		if err != nil {
			return nil, fmt.Errorf("merge-base %s...%s: %w", base, head, err)
		}
		baseCommit = strings.TrimSpace(string(mergeBase))
		if baseCommit == "" {
			return nil, fmt.Errorf("merge-base %s...%s returned no commit", base, head)
		}
	}
	prefix, err := gitPrefix(root)
	if err != nil {
		return nil, err
	}
	changed, err := gitOutput(top, "diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z", "--diff-filter=ACMR", baseCommit, headCommit)
	if err != nil {
		return nil, err
	}
	tree, err := gitOutput(top, "ls-tree", "-r", "-l", "-z", headCommit)
	if err != nil {
		return nil, err
	}
	sizes := make(map[string]int64)
	for _, ref := range parseLsTree(tree) {
		sizes[ref.Path] = ref.Size
	}
	var refs []FileRef
	for _, rel := range splitNul(changed) {
		if rel == "" {
			continue
		}
		if prefix != "" && !strings.HasPrefix(rel, prefix) {
			continue
		}
		// Only regular blobs from the head tree are readable. Symlinks and
		// gitlinks appear in git diff but must not be scanned.
		size, ok := sizes[rel]
		if !ok {
			continue
		}
		refs = append(refs, FileRef{Path: rel, Size: size})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	return &Git{root: top, commit: headCommit, subject: gitSubject(top, headCommit), refs: refs}, nil
}

func (g *Git) Revision() (string, string) {
	return g.commit, g.subject
}

func (g *Git) List(ctx context.Context) ([]FileRef, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return g.refs, nil
}

func (g *Git) Read(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if g.worktree {
		return readRegularFile(g.root, path)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.batch == nil {
		batch, err := newBatchReader(g.root, g.commit)
		if err != nil {
			return nil, err
		}
		g.batch = batch
	}
	return g.batch.Read(path)
}

func (g *Git) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.batch != nil {
		err := g.batch.Close()
		g.batch = nil
		return err
	}
	return nil
}

type batchReader struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Reader
	mu     sync.Mutex
	closed bool
	commit string
}

func newBatchReader(root, commit string) (*batchReader, error) {
	cmd := exec.Command("git", gitArgs(root, "cat-file", "--batch")...)
	cmd.Env = sanitizedEnv()
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	cmd.Stderr = &bytes.Buffer{}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	return &batchReader{cmd: cmd, stdin: stdin, stdout: bufio.NewReader(stdout), commit: commit}, nil
}

func (b *batchReader) Read(path string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, errors.New("git cat-file reader is closed")
	}
	if strings.ContainsAny(path, "\n\r") {
		return nil, fmt.Errorf("path contains a newline and cannot be read safely: %q", path)
	}
	if _, err := fmt.Fprintf(b.stdin, "%s:%s\n", b.commit, path); err != nil {
		return nil, err
	}
	header, err := b.stdout.ReadString('\n')
	if err != nil {
		return nil, err
	}
	header = strings.TrimSuffix(header, "\n")
	if strings.HasSuffix(header, " missing") {
		return nil, fmt.Errorf("object %s:%s not found", b.commit, path)
	}
	fields := strings.Fields(header)
	if len(fields) != 3 {
		return nil, fmt.Errorf("unexpected git cat-file header %q", header)
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil {
		return nil, fmt.Errorf("parse git cat-file size: %w", err)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(b.stdout, data); err != nil {
		return nil, err
	}
	if _, err := b.stdout.ReadByte(); err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return data, nil
}

func (b *batchReader) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	_ = b.stdin.Close()
	return b.cmd.Wait()
}

func gitHead(root string) (string, string) {
	out, err := gitOutput(root, "rev-parse", "--verify", "HEAD")
	if err != nil {
		return "", ""
	}
	commit := strings.TrimSpace(string(out))
	return commit, gitSubject(root, commit)
}

func gitSubject(root, commit string) string {
	// Read the commit object directly. git log can run gpg.program from .git/config.
	out, err := gitOutput(root, "cat-file", "-p", commit)
	if err != nil {
		return ""
	}
	parts := strings.SplitN(string(out), "\n\n", 2)
	if len(parts) != 2 {
		return ""
	}
	subject, _, _ := strings.Cut(parts[1], "\n")
	return strings.TrimSpace(subject)
}

func gitToplevel(root string) (string, error) {
	out, err := gitOutput(root, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", fmt.Errorf("%s is not a Git repository: %w", root, err)
	}
	top := strings.TrimSpace(string(out))
	if top == "" {
		return "", fmt.Errorf("%s is not a Git repository", root)
	}
	abs, err := filepath.Abs(top)
	if err != nil {
		return "", err
	}
	return abs, nil
}

func gitPrefix(root string) (string, error) {
	out, err := gitOutput(root, "rev-parse", "--show-prefix")
	if err != nil {
		return "", fmt.Errorf("resolve git prefix: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func filterPrefix(refs []FileRef, prefix string) []FileRef {
	if prefix == "" {
		return refs
	}
	filtered := refs[:0]
	for _, ref := range refs {
		if strings.HasPrefix(ref.Path, prefix) {
			filtered = append(filtered, ref)
		}
	}
	return filtered
}

func readRegularFile(root, rel string) ([]byte, error) {
	path := filepath.Join(root, filepath.FromSlash(rel))
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%s: symlink rejected", rel)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: not a regular file", rel)
	}
	// shortcut: there is a TOCTOU window between Lstat and ReadFile; use O_NOFOLLOW on Unix if the tree is adversarial.
	return os.ReadFile(path)
}

func gitOutput(root string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", gitArgs(root, args...)...)
	cmd.Env = sanitizedEnv()
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, msg)
		}
		return nil, fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

func gitArgs(root string, args ...string) []string {
	base := []string{"-C", root, "-c", "core.fsmonitor=false", "-c", "core.untrackedCache=false", "-c", "core.hooksPath=" + os.DevNull}
	return append(base, args...)
}

func sanitizedEnv() []string {
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_PAGER=cat",
		"GIT_ATTR_NOSYSTEM=1",
		"LC_ALL=C",
		"LANG=C",
	}
	for _, key := range []string{"PATH", "HOME", "USER", "TMPDIR", "TEMP", "TMP", "SystemRoot", "ComSpec", "PATHEXT"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	return env
}

func splitNul(data []byte) []string {
	parts := bytes.Split(data, []byte{0})
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if len(part) == 0 {
			continue
		}
		out = append(out, string(part))
	}
	return out
}

func parseLsTree(data []byte) []FileRef {
	var refs []FileRef
	for _, entry := range splitNul(data) {
		parts := strings.SplitN(entry, "\t", 2)
		if len(parts) != 2 {
			continue
		}
		fields := strings.Fields(parts[0])
		if len(fields) < 4 || fields[1] != "blob" {
			continue
		}
		if strings.HasPrefix(fields[0], "120000") {
			continue
		}
		size, _ := strconv.ParseInt(fields[3], 10, 64)
		refs = append(refs, FileRef{Path: parts[1], Size: size})
	}
	sort.Slice(refs, func(i, j int) bool { return refs[i].Path < refs[j].Path })
	return refs
}
