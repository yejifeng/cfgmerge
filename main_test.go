package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsSameContent(t *testing.T) {
	tmpDir := t.TempDir()

	fileA := filepath.Join(tmpDir, "a.conf")
	fileB := filepath.Join(tmpDir, "b.conf")
	fileC := filepath.Join(tmpDir, "c.conf")
	fileD := filepath.Join(tmpDir, "d.conf")

	if err := os.WriteFile(fileA, []byte("port 22\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("port 22\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Same byte length (8 bytes), different content
	if err := os.WriteFile(fileC, []byte("port 80\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Different byte length
	if err := os.WriteFile(fileD, []byte("port 2222\n"), 0644); err != nil {
		t.Fatal(err)
	}

	infoB, _ := os.Lstat(fileB)
	infoC, _ := os.Lstat(fileC)
	infoD, _ := os.Lstat(fileD)

	if !isSameContent(fileA, fileB, infoB) {
		t.Errorf("expected identical files to return true")
	}
	if isSameContent(fileA, fileC, infoC) {
		t.Errorf("expected same-size files with different content to return false")
	}
	if isSameContent(fileA, fileD, infoD) {
		t.Errorf("expected different-size files to return false")
	}

	// Symlink comparison
	link1 := filepath.Join(tmpDir, "link1")
	link2 := filepath.Join(tmpDir, "link2")
	link3 := filepath.Join(tmpDir, "link3")
	_ = os.Symlink("/usr/share/zoneinfo/UTC", link1)
	_ = os.Symlink("/usr/share/zoneinfo/UTC", link2)
	_ = os.Symlink("/usr/share/zoneinfo/America/Los_Angeles", link3)

	infoLink2, _ := os.Lstat(link2)
	infoLink3, _ := os.Lstat(link3)

	if !isSameContent(link1, link2, infoLink2) {
		t.Errorf("expected symlinks with identical targets to return true")
	}
	if isSameContent(link1, link3, infoLink3) {
		t.Errorf("expected symlinks with different targets to return false")
	}
	if isSameContent(fileA, link1, infoLink2) {
		t.Errorf("expected regular file vs symlink to return false")
	}
}

func TestInstallFileNewAndOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	if err := os.MkdirAll(stagedDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Test installing a brand new file into a nested path
	srcNew := filepath.Join(stagedDir, "nginx.conf")
	dstNew := filepath.Join(destDir, "usr/local/etc/nginx/nginx.conf")
	if err := os.WriteFile(srcNew, []byte("worker_processes auto;\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcNew, dstNew, backupDir); err != nil {
		t.Fatalf("installFile failed for new file: %v", err)
	}

	gotNew, err := os.ReadFile(dstNew)
	if err != nil {
		t.Fatalf("failed to read installed file: %v", err)
	}
	if string(gotNew) != "worker_processes auto;\n" {
		t.Errorf("unexpected installed content: %q", string(gotNew))
	}

	// Ensure no backup was created for a brand new file
	bakForNew := filepath.Join(backupDir, dstNew)
	if _, err := os.Lstat(bakForNew); !os.IsNotExist(err) {
		t.Errorf("expected no backup for newly created file, but found %s", bakForNew)
	}

	// 2. Test overwriting an existing file (must backup old content and preserve 0600 mode)
	srcUpdated := filepath.Join(stagedDir, "sshd_config")
	dstExisting := filepath.Join(destDir, "etc/ssh/sshd_config")
	if err := os.MkdirAll(filepath.Dir(dstExisting), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstExisting, []byte("PermitRootLogin yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcUpdated, []byte("PermitRootLogin prohibit-password\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcUpdated, dstExisting, backupDir); err != nil {
		t.Fatalf("installFile failed for overwrite: %v", err)
	}

	// Verify updated content
	gotUpdated, err := os.ReadFile(dstExisting)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotUpdated) != "PermitRootLogin prohibit-password\n" {
		t.Errorf("expected updated content, got %q", string(gotUpdated))
	}

	// Verify original restrictive permission (0600) was preserved
	infoExisting, err := os.Lstat(dstExisting)
	if err != nil {
		t.Fatal(err)
	}
	if infoExisting.Mode().Perm() != 0600 {
		t.Errorf("expected original permissions 0600 to be preserved, got %04o", infoExisting.Mode().Perm())
	}

	// Verify old file was backed up accurately
	bakForExisting := filepath.Join(backupDir, dstExisting)
	gotBackup, err := os.ReadFile(bakForExisting)
	if err != nil {
		t.Fatalf("expected backup file at %s, got error: %v", bakForExisting, err)
	}
	if string(gotBackup) != "PermitRootLogin yes\n" {
		t.Errorf("backup content mismatch: got %q", string(gotBackup))
	}
}

func TestInstallFileSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	_ = os.MkdirAll(stagedDir, 0755)
	_ = os.MkdirAll(destDir, 0755)

	srcLink := filepath.Join(stagedDir, "localtime")
	dstLink := filepath.Join(destDir, "localtime")

	_ = os.Symlink("/usr/share/zoneinfo/UTC", dstLink)
	_ = os.Symlink("/usr/share/zoneinfo/Asia/Shanghai", srcLink)

	if err := installFile(srcLink, dstLink, backupDir); err != nil {
		t.Fatalf("installFile failed for symlink: %v", err)
	}

	gotTarget, err := os.Readlink(dstLink)
	if err != nil {
		t.Fatal(err)
	}
	if gotTarget != "/usr/share/zoneinfo/Asia/Shanghai" {
		t.Errorf("expected symlink target Asia/Shanghai, got %s", gotTarget)
	}

	bakLink := filepath.Join(backupDir, dstLink)
	bakTarget, err := os.Readlink(bakLink)
	if err != nil {
		t.Fatalf("expected symlink backup at %s: %v", bakLink, err)
	}
	if bakTarget != "/usr/share/zoneinfo/UTC" {
		t.Errorf("expected backed up symlink target UTC, got %s", bakTarget)
	}
}

func TestDryRunCLIIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "cfgmerge")

	// Build the actual CLI binary for end-to-end testing
	buildCmd := exec.Command("go", "build", "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build binary: %v\n%s", err, string(out))
	}

	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")

	// Populate staged directory with:
	// 1) ignored .git and .DS_Store files
	// 2) an identical file (should be skipped silently)
	// 3) a modified file (should trigger DIFF DETECTED)
	// 4) a brand new file (should trigger NEW FILE)
	_ = os.MkdirAll(filepath.Join(stagedDir, ".git"), 0755)
	_ = os.WriteFile(filepath.Join(stagedDir, ".git", "config"), []byte("[core]\n"), 0644)
	_ = os.WriteFile(filepath.Join(stagedDir, ".DS_Store"), []byte("junk"), 0644)

	_ = os.MkdirAll(filepath.Join(stagedDir, "etc"), 0755)
	_ = os.MkdirAll(filepath.Join(destDir, "etc"), 0755)

	// Identical file
	_ = os.WriteFile(filepath.Join(stagedDir, "etc", "hosts"), []byte("127.0.0.1 localhost\n"), 0644)
	_ = os.WriteFile(filepath.Join(destDir, "etc", "hosts"), []byte("127.0.0.1 localhost\n"), 0644)

	// Modified file
	_ = os.WriteFile(filepath.Join(stagedDir, "etc", "rc.conf"), []byte("hostname=\"web02\"\n"), 0644)
	_ = os.WriteFile(filepath.Join(destDir, "etc", "rc.conf"), []byte("hostname=\"web01\"\n"), 0644)

	// New file
	_ = os.MkdirAll(filepath.Join(stagedDir, "usr", "local", "etc"), 0755)
	_ = os.WriteFile(filepath.Join(stagedDir, "usr", "local", "etc", "app.conf"), []byte("debug=false\n"), 0644)

	// Execute CLI with --dry-run
	runCmd := exec.Command(binPath, "--dry-run", stagedDir, destDir)
	outBytes, err := runCmd.CombinedOutput()
	output := string(outBytes)
	if err != nil {
		t.Fatalf("cfgmerge --dry-run exited with error: %v\nOutput:\n%s", err, output)
	}

	// Verify expected CLI output markers
	expectedMarkers := []string{
		"[DRY-RUN mode enabled",
		"[NEW FILE]",
		"app.conf",
		"[DIFF DETECTED]",
		"rc.conf",
		"Scanned 3 file(s), found 2 new or modified item(s)",
	}
	for _, marker := range expectedMarkers {
		if !strings.Contains(output, marker) {
			t.Errorf("expected output to contain %q, full output:\n%s", marker, output)
		}
	}

	// Ensure identical file and ignored files were NOT reported as changes
	if strings.Contains(output, "hosts") {
		t.Errorf("expected identical file 'hosts' to be skipped silently, output:\n%s", output)
	}
	if strings.Contains(output, ".git") || strings.Contains(output, ".DS_Store") {
		t.Errorf("expected metadata files (.git/.DS_Store) to be ignored, output:\n%s", output)
	}

	// Strictly verify destination filesystem was NOT modified during --dry-run
	if _, err := os.Stat(filepath.Join(destDir, "usr", "local", "etc", "app.conf")); !os.IsNotExist(err) {
		t.Errorf("dry-run must not create new files on disk")
	}
	rcContent, err := os.ReadFile(filepath.Join(destDir, "etc", "rc.conf"))
	if err != nil || string(rcContent) != "hostname=\"web01\"\n" {
		t.Errorf("dry-run must not overwrite existing files on disk, got: %q", string(rcContent))
	}
}

func TestVersionCLIIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := filepath.Join(tmpDir, "cfgmerge")

	ldflags := "-X main.Version=v1.2.3 -X main.Commit=abc1234 -X main.BuildTime=2026-12-07T00:00:00Z"
	buildCmd := exec.Command("go", "build", "-ldflags", ldflags, "-o", binPath, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("failed to build binary with ldflags: %v\n%s", err, string(out))
	}

	for _, flagArg := range []string{"--version", "-v"} {
		outBytes, err := exec.Command(binPath, flagArg).CombinedOutput()
		output := string(outBytes)
		if err != nil {
			t.Fatalf("cfgmerge %s failed: %v\n%s", flagArg, err, output)
		}
		for _, want := range []string{"v1.2.3", "abc1234", "2026-12-07T00:00:00Z"} {
			if !strings.Contains(output, want) {
				t.Errorf("expected %s output to contain %q, got: %q", flagArg, want, output)
			}
		}
	}
}
