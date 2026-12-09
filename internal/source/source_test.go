package source

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func requireGit(t *testing.T) {
	t.Helper()
	if !GitAvailable() {
		t.Skip("git is not available")
	}
}

func gitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func gitTestInput(t *testing.T, dir, input string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func initTestRepo(t *testing.T) string {
	t.Helper()
	requireGit(t)
	dir := t.TempDir()
	gitTest(t, dir, "init", "-b", "main")
	return dir
}

func writeTestFile(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDirSourceSkipsNoiseDirectories(t *testing.T) {
	dir := t.TempDir()
	writeTestFile(t, dir, "main.go", "package main\n")
	writeTestFile(t, dir, "node_modules/pkg/index.js", "x\n")
	writeTestFile(t, dir, "vendor/lib/x.go", "package lib\n")
	src, err := NewDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := src.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].Path != "main.go" {
		t.Fatalf("unexpected refs: %+v", refs)
	}
}

func TestGitReportsRevisionAndSubject(t *testing.T) {
	dir := initTestRepo(t)
	writeTestFile(t, dir, "a.txt", "one\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "one")
	writeTestFile(t, dir, "a.txt", "two\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "two")

	worktree, err := NewGitWorktree(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	commit, subject := worktree.Revision()
	if commit == "" || subject != "two" {
		t.Fatalf("worktree revision: %q %q", commit, subject)
	}
	_ = worktree.Close()

	rev, err := NewGitRev(dir, "HEAD~1")
	if err != nil {
		t.Fatal(err)
	}
	if commit, subject = rev.Revision(); commit == "" || subject != "one" {
		t.Fatalf("rev revision: %q %q", commit, subject)
	}
	_ = rev.Close()
}

func TestGitWorktreeRespectsGitignore(t *testing.T) {
	dir := initTestRepo(t)
	writeTestFile(t, dir, ".gitignore", "ignored.txt\n")
	writeTestFile(t, dir, "tracked.txt", "tracked\n")
	gitTest(t, dir, "add", ".gitignore", "tracked.txt")
	gitTest(t, dir, "commit", "-m", "initial")
	writeTestFile(t, dir, "untracked.txt", "untracked\n")
	writeTestFile(t, dir, "ignored.txt", "ignored\n")

	src, err := NewGitWorktree(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	refs, _ := src.List(context.Background())
	if !containsPath(refs, "tracked.txt") || containsPath(refs, "untracked.txt") || containsPath(refs, "ignored.txt") {
		t.Fatalf("unexpected default refs: %+v", refs)
	}
	_ = src.Close()

	all, err := NewGitWorktree(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	refs, _ = all.List(context.Background())
	if !containsPath(refs, "tracked.txt") || !containsPath(refs, "untracked.txt") || containsPath(refs, "ignored.txt") {
		t.Fatalf("unexpected --all refs: %+v", refs)
	}
	_ = all.Close()
}

func TestGitRevAndDiff(t *testing.T) {
	dir := initTestRepo(t)
	writeTestFile(t, dir, "a.txt", "one\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "one")
	writeTestFile(t, dir, "b.txt", "two\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "two")
	writeTestFile(t, dir, "a.txt", "changed\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "three")

	rev, err := NewGitRev(dir, "HEAD~2")
	if err != nil {
		t.Fatal(err)
	}
	refs, _ := rev.List(context.Background())
	if !containsPath(refs, "a.txt") || containsPath(refs, "b.txt") {
		t.Fatalf("unexpected rev refs: %+v", refs)
	}
	content, err := rev.Read(context.Background(), "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "one\n" {
		t.Fatalf("unexpected blob: %q", content)
	}
	_ = rev.Close()

	diff, err := NewGitDiff(dir, "HEAD~1", "HEAD", false)
	if err != nil {
		t.Fatal(err)
	}
	refs, _ = diff.List(context.Background())
	if len(refs) != 1 || refs[0].Path != "a.txt" {
		t.Fatalf("unexpected diff refs: %+v", refs)
	}
	content, err = diff.Read(context.Background(), "a.txt")
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != "changed\n" {
		t.Fatalf("unexpected diff blob: %q", content)
	}
	_ = diff.Close()
}

func TestGitDoesNotExecuteRepositoryCode(t *testing.T) {
	dir := initTestRepo(t)
	writeTestFile(t, dir, "a.txt", "one\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "one")
	writeTestFile(t, dir, "a.txt", "two\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "two")

	hookMarker := filepath.Join(dir, "hook-ran")
	hook := filepath.Join(dir, ".git", "hooks", "post-checkout")
	if err := os.WriteFile(hook, []byte("#!/bin/sh\ntouch "+hookMarker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestFile(t, dir, ".gitattributes", "*.txt diff=evil\n")
	gitTest(t, dir, "add", ".gitattributes")
	gitTest(t, dir, "commit", "-m", "attributes")

	// Create a commit with a gpgsig header. Older code used git log, which
	// would execute gpg.program when it saw this header.
	tree := strings.TrimSpace(gitTest(t, dir, "rev-parse", "HEAD^{tree}"))
	parent := strings.TrimSpace(gitTest(t, dir, "rev-parse", "HEAD"))
	signed := "tree " + tree + "\n" +
		"parent " + parent + "\n" +
		"author Test <test@example.com> 1700000000 +0000\n" +
		"committer Test <test@example.com> 1700000000 +0000\n" +
		"gpgsig -----BEGIN PGP SIGNATURE-----\n" +
		" fake\n" +
		" -----END PGP SIGNATURE-----\n" +
		"\n" +
		"signed subject\n"
	signedHash := strings.TrimSpace(gitTestInput(t, dir, signed, "hash-object", "-t", "commit", "-w", "--stdin"))
	gitTest(t, dir, "update-ref", "refs/heads/main", signedHash)

	fsMarker := filepath.Join(dir, "fsmonitor-ran")
	fsScript := filepath.Join(dir, "fsmonitor.sh")
	if err := os.WriteFile(fsScript, []byte("#!/bin/sh\ntouch "+fsMarker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitTest(t, dir, "config", "core.fsmonitor", fsScript)
	extMarker := filepath.Join(dir, "extdiff-ran")
	extScript := filepath.Join(dir, "extdiff.sh")
	if err := os.WriteFile(extScript, []byte("#!/bin/sh\ntouch "+extMarker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitTest(t, dir, "config", "diff.evil.command", extScript)

	gpgMarker := filepath.Join(dir, "gpg-ran")
	gpgScript := filepath.Join(dir, "gpg.sh")
	if err := os.WriteFile(gpgScript, []byte("#!/bin/sh\ntouch "+gpgMarker+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	gitTest(t, dir, "config", "gpg.program", gpgScript)
	gitTest(t, dir, "config", "log.showSignature", "true")

	worktree, err := NewGitWorktree(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = worktree.List(context.Background())
	_ = worktree.Close()

	diff, err := NewGitDiff(dir, "HEAD~2", "HEAD~1", false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = diff.List(context.Background())
	_ = diff.Close()

	for _, marker := range []string{hookMarker, fsMarker, extMarker, gpgMarker} {
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("repository code executed: %s exists", marker)
		}
	}
}

func TestGitWorktreeRejectsSymlink(t *testing.T) {
	dir := initTestRepo(t)
	secretDir := t.TempDir()
	secret := filepath.Join(secretDir, "secret.conf")
	if err := os.WriteFile(secret, []byte("OUTSIDE_REPO_SECRET\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "leak.conf")
	if err := os.Symlink(secret, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	gitTest(t, dir, "add", "leak.conf")
	gitTest(t, dir, "commit", "-m", "symlink")
	src, err := NewGitWorktree(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	defer src.Close()
	refs, err := src.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if containsPath(refs, "leak.conf") {
		t.Fatalf("symlink was listed: %+v", refs)
	}
	if _, err := src.Read(context.Background(), "leak.conf"); err == nil {
		t.Fatal("reading a symlink must fail")
	}
}

func TestGitDiffIgnoresSymlinks(t *testing.T) {
	dir := initTestRepo(t)
	writeTestFile(t, dir, "base.go", "package base\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "base")
	if err := os.Symlink("crypto/rsa", filepath.Join(dir, "link.go")); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
	gitTest(t, dir, "add", "link.go")
	gitTest(t, dir, "commit", "-m", "symlink")

	diff, err := NewGitDiff(dir, "HEAD~1", "HEAD", false)
	if err != nil {
		t.Fatal(err)
	}
	refs, err := diff.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if containsPath(refs, "link.go") {
		t.Fatalf("symlink was listed in diff: %+v", refs)
	}
	_ = diff.Close()
}

func TestGitSubdirScan(t *testing.T) {
	dir := initTestRepo(t)
	writeTestFile(t, dir, "top.conf", "top\n")
	writeTestFile(t, dir, "sub/a.txt", "sub\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "initial")
	sub := filepath.Join(dir, "sub")

	worktree, err := NewGitWorktree(sub, false)
	if err != nil {
		t.Fatal(err)
	}
	refs, _ := worktree.List(context.Background())
	if containsPath(refs, "top.conf") || !containsPath(refs, "sub/a.txt") {
		t.Fatalf("unexpected subdir worktree refs: %+v", refs)
	}
	_ = worktree.Close()

	rev, err := NewGitRev(sub, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	refs, _ = rev.List(context.Background())
	if containsPath(refs, "top.conf") || !containsPath(refs, "sub/a.txt") {
		t.Fatalf("unexpected subdir rev refs: %+v", refs)
	}
	_ = rev.Close()
}

func TestGitDiffTripleDotUsesMergeBase(t *testing.T) {
	dir := initTestRepo(t)
	writeTestFile(t, dir, "shared.conf", "base\n")
	writeTestFile(t, dir, "main.conf", "base\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "base")
	gitTest(t, dir, "branch", "feature")

	writeTestFile(t, dir, "shared.conf", "main-change\n")
	writeTestFile(t, dir, "main.conf", "main-change\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "main")

	gitTest(t, dir, "checkout", "feature")
	writeTestFile(t, dir, "feature.conf", "feature\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "feature")
	gitTest(t, dir, "checkout", "main")

	twoDot, err := NewGitDiff(dir, "main", "feature", false)
	if err != nil {
		t.Fatal(err)
	}
	twoRefs, _ := twoDot.List(context.Background())
	_ = twoDot.Close()

	tripleDot, err := NewGitDiff(dir, "main", "feature", true)
	if err != nil {
		t.Fatal(err)
	}
	tripleRefs, _ := tripleDot.List(context.Background())
	_ = tripleDot.Close()

	if !containsPath(tripleRefs, "feature.conf") {
		t.Fatalf("triple-dot diff must include feature.conf: %+v", tripleRefs)
	}
	if containsPath(tripleRefs, "shared.conf") || containsPath(tripleRefs, "main.conf") {
		t.Fatalf("triple-dot diff leaked main-only changes: %+v", tripleRefs)
	}
	if !containsPath(twoRefs, "shared.conf") {
		t.Fatalf("two-dot diff should include main-only changes: %+v", twoRefs)
	}
}

func TestBatchReaderRejectsNewline(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("newlines in file names are not supported on Windows")
	}
	dir := initTestRepo(t)
	writeTestFile(t, dir, "bad\nname.conf", "x\n")
	gitTest(t, dir, "add", ".")
	gitTest(t, dir, "commit", "-m", "newline")
	rev, err := NewGitRev(dir, "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	defer rev.Close()
	if _, err := rev.Read(context.Background(), "bad\nname.conf"); err == nil {
		t.Fatal("expected newline path to be rejected")
	}
}

func containsPath(refs []FileRef, path string) bool {
	for _, ref := range refs {
		if ref.Path == path {
			return true
		}
	}
	return false
}
