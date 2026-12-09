package source

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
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

	diff, err := NewGitDiff(dir, "HEAD~1", "HEAD")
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

	worktree, err := NewGitWorktree(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = worktree.List(context.Background())
	_ = worktree.Close()

	diff, err := NewGitDiff(dir, "HEAD~2", "HEAD~1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = diff.List(context.Background())
	_ = diff.Close()

	for _, marker := range []string{hookMarker, fsMarker, extMarker} {
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("repository code executed: %s exists", marker)
		}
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
