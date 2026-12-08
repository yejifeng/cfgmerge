package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func captureFile(t *testing.T, target **os.File, fn func()) string {
	t.Helper()
	orig := *target
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	*target = w

	done := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		done <- buf.String()
	}()

	fn()

	_ = w.Close()
	*target = orig
	out := <-done
	_ = r.Close()
	return out
}

func captureStdout(t *testing.T, fn func()) string {
	return captureFile(t, &os.Stdout, fn)
}

func captureStderr(t *testing.T, fn func()) string {
	return captureFile(t, &os.Stderr, fn)
}

var (
	testBinOnce sync.Once
	testBinPath string
	testBinErr  error
)

func buildTestBinary(t *testing.T) string {
	t.Helper()
	testBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "cfgmerge-test-bin-*")
		if err != nil {
			testBinErr = err
			return
		}
		testBinPath = filepath.Join(dir, "cfgmerge")
		if out, err := exec.Command("go", "build", "-o", testBinPath, ".").CombinedOutput(); err != nil {
			testBinErr = fmt.Errorf("%v: %s", err, out)
		}
	})
	if testBinErr != nil {
		t.Fatalf("failed to build test binary: %v", testBinErr)
	}
	return testBinPath
}

func TestResolveToolBinWritablePathRejected(t *testing.T) {
	tmpDir := t.TempDir()
	fakeDir := filepath.Join(tmpDir, "bin")
	if err := os.MkdirAll(fakeDir, 0755); err != nil {
		t.Fatal(err)
	}
	writableTool := filepath.Join(fakeDir, "faketool")
	if err := os.WriteFile(writableTool, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(writableTool, 0775); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeDir)

	var resolved string
	errOut := captureStderr(t, func() {
		resolved = resolveToolBin("/nonexistent/faketool", "faketool")
	})
	if resolved != "/nonexistent/faketool" {
		t.Errorf("expected fallback to /nonexistent/faketool when PATH binary is group-writable, got %q", resolved)
	}
	if !strings.Contains(errOut, "possible PATH hijack") {
		t.Errorf("expected PATH hijack warning on stderr, got: %q", errOut)
	}
}

func TestResolveBackupPathValidation(t *testing.T) {
	bakRoot := "/var/backups/cfgmerge/run1"
	if got, err := resolveBackupPath(bakRoot, "/etc/nginx/nginx.conf"); err != nil || got != "/var/backups/cfgmerge/run1/etc/nginx/nginx.conf" {
		t.Fatalf("unexpected valid backup path: got=%q err=%v", got, err)
	}
	for _, bad := range []string{"", ".", "..", "../etc/passwd"} {
		if got, err := resolveBackupPath(bakRoot, bad); err == nil {
			t.Errorf("expected error for invalid dst %q, got %q", bad, got)
		}
	}
}

func TestShowColorDiffMissingDiffBinary(t *testing.T) {
	oldBin := diffBin
	diffBin = "/nonexistent/diff"
	t.Cleanup(func() { diffBin = oldBin })

	errOut := captureStderr(t, func() {
		showColorDiff("/nonexistent/old.conf", "/nonexistent/new.conf", false, nil)
	})
	if !strings.Contains(errOut, "Error running diff") {
		t.Errorf("expected diff execution failure to be reported, got: %q", errOut)
	}
}

func TestRunSdiffMergeMissingSdiffBinary(t *testing.T) {
	oldBin := sdiffBin
	sdiffBin = "/nonexistent/sdiff"
	t.Cleanup(func() { sdiffBin = oldBin })

	mergedTmp, ok := runSdiffMerge("/nonexistent/old.conf", "/nonexistent/new.conf", nil)
	if ok {
		t.Errorf("expected merge to fail when sdiff is unavailable")
	}
	if mergedTmp != "" {
		_ = os.Remove(mergedTmp)
		t.Errorf("expected no temp path on failure, got %s", mergedTmp)
	}
}

func TestRunSdiffMergeEmptyResultIsInstallable(t *testing.T) {
	fakeBin := t.TempDir()
	script := filepath.Join(fakeBin, "sdiff")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	oldBin := sdiffBin
	sdiffBin = script
	t.Cleanup(func() { sdiffBin = oldBin })

	mergedTmp, ok := runSdiffMerge("/nonexistent/old.conf", "/nonexistent/new.conf", nil)
	if !ok {
		t.Fatalf("expected empty merge result to be treated as success (installable)")
	}
	info, err := os.Stat(mergedTmp)
	if err != nil {
		t.Fatalf("expected merged temp file to exist: %v", err)
	}
	if info.Size() != 0 {
		t.Errorf("expected empty merged file, got %d bytes", info.Size())
	}
	_ = os.Remove(mergedTmp)
}

func TestIsPlainTextFile(t *testing.T) {
	tmpDir := t.TempDir()

	emptyFile := filepath.Join(tmpDir, "empty.txt")
	_ = os.WriteFile(emptyFile, []byte{}, 0644)

	utf8XML := filepath.Join(tmpDir, "config.xml")
	_ = os.WriteFile(utf8XML, []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root><item>配置</item></root>\n"), 0644)

	bomXML := filepath.Join(tmpDir, "bom.xml")
	bomData := append([]byte{0xEF, 0xBB, 0xBF}, []byte("<cfg>\t<k>v</k>\r\n</cfg>")...)
	_ = os.WriteFile(bomXML, bomData, 0644)

	nonUTF8Conf := filepath.Join(tmpDir, "non_utf8.conf")
	_ = os.WriteFile(nonUTF8Conf, []byte("key=\xff\xfe\xfd\n"), 0644)

	pngFile := filepath.Join(tmpDir, "icon.png")
	_ = os.WriteFile(pngFile, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d}, 0644)

	nulFile := filepath.Join(tmpDir, "has_nul.conf")
	_ = os.WriteFile(nulFile, []byte("key=val\x00rest"), 0644)

	linkFile := filepath.Join(tmpDir, "link.txt")
	_ = os.Symlink(utf8XML, linkFile)

	if !isPlainTextFile(emptyFile) {
		t.Errorf("expected empty file to be treated as plain text")
	}
	if !isPlainTextFile(utf8XML) {
		t.Errorf("expected UTF-8 XML file to be treated as plain text")
	}
	if !isPlainTextFile(bomXML) {
		t.Errorf("expected UTF-8 BOM XML file to be treated as plain text")
	}
	if isPlainTextFile(nonUTF8Conf) {
		t.Errorf("expected invalid UTF-8 bytes even with .conf suffix to be treated as binary")
	}
	if isPlainTextFile(pngFile) {
		t.Errorf("expected PNG file to be treated as binary")
	}
	if isPlainTextFile(nulFile) {
		t.Errorf("expected file containing NUL byte to be treated as binary")
	}
	if isPlainTextFile(linkFile) {
		t.Errorf("expected symlink to return false from isPlainTextFile")
	}
}

func TestInteractivePromptsActions(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")

	setStdin := func(input string) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		orig := os.Stdin
		os.Stdin = r
		t.Cleanup(func() {
			os.Stdin = orig
			_ = r.Close()
		})
		if _, err := w.Write([]byte(input)); err != nil {
			t.Fatal(err)
		}
		_ = w.Close()
	}

	session := &mergeSession{}
	srcNew := filepath.Join(tmpDir, "new.conf")
	dstNew := filepath.Join(destDir, "new.conf")
	_ = os.WriteFile(srcNew, []byte("a=1\n"), 0644)

	setStdin("?\nq\n")
	if res := handleNewFilePrompt(srcNew, dstNew, destDir, bakDir, session); res != promptAbort {
		t.Errorf("expected promptAbort on q, got %v", res)
	}

	binDst := filepath.Join(tmpDir, "a.bin")
	binSrc := filepath.Join(tmpDir, "b.bin")
	_ = os.WriteFile(binDst, []byte{0x00, 0x01}, 0644)
	_ = os.WriteFile(binSrc, []byte{0x00, 0x02}, 0644)
	setStdin("h\ns\n")
	if res := handleBinaryPrompt(binSrc, binDst, destDir, bakDir, session); res != promptNextFile {
		t.Errorf("expected promptNextFile on s, got %v", res)
	}

	fakeBin := t.TempDir()
	sdiffScript := filepath.Join(fakeBin, "sdiff")
	// sdiff 调用参数为: $1="-o", $2=tmpPath, $3="--", $4=oldFile, $5=newFile
	_ = os.WriteFile(sdiffScript, []byte("#!/bin/sh\necho 'merged=1' > \"$2\"\nexit 0\n"), 0755)
	oldSdiff := sdiffBin
	sdiffBin = sdiffScript
	t.Cleanup(func() { sdiffBin = oldSdiff })

	oldDiff := diffBin
	diffScript := filepath.Join(fakeBin, "diff")
	_ = os.WriteFile(diffScript, []byte("#!/bin/sh\necho '-old'\necho '+new'\nexit 1\n"), 0755)
	diffBin = diffScript
	t.Cleanup(func() { diffBin = oldDiff })

	_ = os.MkdirAll(destDir, 0755)
	txtDst := filepath.Join(destDir, "app.conf")
	txtSrc := filepath.Join(tmpDir, "app.conf")
	_ = os.WriteFile(txtDst, []byte("old=1\n"), 0644)
	_ = os.WriteFile(txtSrc, []byte("new=1\n"), 0644)

	setStdin("d\nm\ny\n")
	if res := handleTextDiffPrompt(txtSrc, txtDst, destDir, bakDir, false, session); res != promptNextFile {
		t.Errorf("expected promptNextFile after merge install, got %v", res)
	}
	gotMerged, err := os.ReadFile(txtDst)
	if err != nil || string(gotMerged) != "merged=1\n" {
		t.Errorf("expected merged content installed, got err=%v content=%q", err, string(gotMerged))
	}
}

func TestIsSameContent(t *testing.T) {
	tmpDir := t.TempDir()

	fileA := filepath.Join(tmpDir, "a.conf")
	fileB := filepath.Join(tmpDir, "b.conf")
	fileC := filepath.Join(tmpDir, "c.conf")
	fileD := filepath.Join(tmpDir, "d.conf")

	_ = os.WriteFile(fileA, []byte("port 22\n"), 0644)
	_ = os.WriteFile(fileB, []byte("port 22\n"), 0644)
	_ = os.WriteFile(fileC, []byte("port 80\n"), 0644)
	_ = os.WriteFile(fileD, []byte("port 2222\n"), 0644)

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

	binSame1 := filepath.Join(tmpDir, "bin_same_1.dat")
	binSame2 := filepath.Join(tmpDir, "bin_same_2.dat")
	binDiff := filepath.Join(tmpDir, "bin_diff.dat")
	_ = os.WriteFile(binSame1, []byte{0x00, 0x10, 0x20, 0x30, 0x80}, 0644)
	_ = os.WriteFile(binSame2, []byte{0x00, 0x10, 0x20, 0x30, 0x80}, 0644)
	_ = os.WriteFile(binDiff, []byte{0x00, 0x10, 0x20, 0x30, 0x81}, 0644)

	infoBinSame2, _ := os.Lstat(binSame2)
	infoBinDiff, _ := os.Lstat(binDiff)

	if !isSameContent(binSame1, binSame2, infoBinSame2) {
		t.Errorf("expected binary files with identical sha256 to return true")
	}
	if isSameContent(binSame1, binDiff, infoBinDiff) {
		t.Errorf("expected binary files with different sha256 to return false")
	}
}

func TestBinaryComparisonAndPreviewFormat(t *testing.T) {
	tmpDir := t.TempDir()

	dstData := []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01}
	srcData := []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x02, 0x03}

	dstFile := filepath.Join(tmpDir, "dst.png")
	srcFile := filepath.Join(tmpDir, "src.png")
	_ = os.WriteFile(dstFile, dstData, 0644)
	_ = os.WriteFile(srcFile, srcData, 0644)

	dstHash := sha256.Sum256(dstData)
	srcHash := sha256.Sum256(srcData)

	out := captureStdout(t, func() {
		printBinaryComparison(dstFile, srcFile)
	})

	for _, want := range []string{
		"  size   : 6",
		"  sha256 : " + hex.EncodeToString(dstHash[:]),
		"  size   : 7",
		"  sha256 : " + hex.EncodeToString(srcHash[:]),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected binary comparison output to contain %q, got:\n%s", want, out)
		}
	}
}

func TestInstallFileNewAndOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	_ = os.MkdirAll(stagedDir, 0755)

	srcNew := filepath.Join(stagedDir, "nginx.conf")
	dstNew := filepath.Join(destDir, "usr/local/etc/nginx/nginx.conf")
	_ = os.WriteFile(srcNew, []byte("worker_processes auto;\n"), 0644)

	if err := installFile(srcNew, dstNew, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for new file: %v", err)
	}
	gotNew, _ := os.ReadFile(dstNew)
	if string(gotNew) != "worker_processes auto;\n" {
		t.Errorf("unexpected installed content: %q", string(gotNew))
	}

	srcUpdated := filepath.Join(stagedDir, "sshd_config")
	dstExisting := filepath.Join(destDir, "etc/ssh/sshd_config")
	_ = os.MkdirAll(filepath.Dir(dstExisting), 0755)
	_ = os.WriteFile(dstExisting, []byte("PermitRootLogin yes\n"), 0600)
	_ = os.WriteFile(srcUpdated, []byte("PermitRootLogin prohibit-password\n"), 0644)

	if err := installFile(srcUpdated, dstExisting, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for overwrite: %v", err)
	}
	infoExisting, _ := os.Lstat(dstExisting)
	if infoExisting.Mode().Perm() != 0600 {
		t.Errorf("expected original permissions 0600 to be preserved, got %04o", infoExisting.Mode().Perm())
	}
	gotBackup, _ := os.ReadFile(filepath.Join(backupDir, dstExisting))
	if string(gotBackup) != "PermitRootLogin yes\n" {
		t.Errorf("backup content mismatch: got %q", string(gotBackup))
	}
}

func TestInstallFileBackupCollisionAndSymlinkDirRejected(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	outsideDir := filepath.Join(tmpDir, "outside")
	_ = os.MkdirAll(outsideDir, 0755)

	dstFile := filepath.Join(destDir, "etc", "app.conf")
	_ = os.MkdirAll(filepath.Dir(dstFile), 0755)
	_ = os.WriteFile(dstFile, []byte("v1\n"), 0644)
	srcFile := filepath.Join(tmpDir, "staged.conf")
	_ = os.WriteFile(srcFile, []byte("v2\n"), 0644)

	if err := installFile(srcFile, dstFile, destDir, backupDir); err != nil {
		t.Fatalf("first installFile failed: %v", err)
	}
	if err := installFile(srcFile, dstFile, destDir, backupDir); err == nil || !strings.Contains(err.Error(), "backup already exists") {
		t.Fatalf("expected backup collision error, got: %v", err)
	}

	symlinkParent := filepath.Join(destDir, "linked_etc")
	_ = os.Symlink(outsideDir, symlinkParent)
	escapedDst := filepath.Join(symlinkParent, "escape.conf")
	if err := installFile(srcFile, escapedDst, destDir, backupDir); err == nil || !strings.Contains(err.Error(), "symlink directory") {
		t.Fatalf("expected symlink directory traversal to be rejected, got: %v", err)
	}
}

func TestInstallFileSymlinkAndOverSymlinkDst(t *testing.T) {
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	_ = os.MkdirAll(stagedDir, 0755)
	_ = os.MkdirAll(destDir, 0755)

	srcLink := filepath.Join(stagedDir, "localtime")
	dstLink := filepath.Join(destDir, "localtime")
	targetFile := filepath.Join(tmpDir, "zoneinfo-UTC")
	_ = os.WriteFile(targetFile, []byte("TZif-UTC-old\n"), 0644)
	_ = os.Symlink(targetFile, dstLink)
	_ = os.Symlink("/usr/share/zoneinfo/Asia/Shanghai", srcLink)

	if err := installFile(srcLink, dstLink, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for symlink: %v", err)
	}
	gotContent, _ := os.ReadFile(filepath.Join(backupDir, dstLink) + ".content")
	if string(gotContent) != "TZif-UTC-old\n" {
		t.Errorf("unexpected content snapshot: %q", string(gotContent))
	}

	availFile := filepath.Join(destDir, "sites-available", "default")
	enabledLink := filepath.Join(destDir, "sites-enabled", "default")
	_ = os.MkdirAll(filepath.Dir(availFile), 0755)
	_ = os.MkdirAll(filepath.Dir(enabledLink), 0755)
	_ = os.WriteFile(availFile, []byte("server {\n}\n"), 0644)
	_ = os.Symlink(filepath.Join("..", "sites-available", "default"), enabledLink)

	srcFile := filepath.Join(tmpDir, "staged-default")
	_ = os.WriteFile(srcFile, []byte("server {\n listen 443;\n}\n"), 0644)
	if err := installFile(srcFile, enabledLink, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed over symlink dst: %v", err)
	}
	gotAvail, _ := os.ReadFile(availFile)
	if string(gotAvail) != "server {\n}\n" {
		t.Errorf("symlink target was clobbered: %q", string(gotAvail))
	}
}

func TestInstallFilePreservesSpecialBitsAndRejectsChangedSrc(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	dstFile := filepath.Join(destDir, "etc", "special.conf")
	_ = os.MkdirAll(filepath.Dir(dstFile), 0755)
	_ = os.WriteFile(dstFile, []byte("old\n"), 0600)
	_ = os.Chmod(dstFile, 0o600|os.ModeSetuid)

	srcFile := filepath.Join(tmpDir, "staged.conf")
	_ = os.WriteFile(srcFile, []byte("new\n"), 0644)

	if err := installFile(srcFile, dstFile, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}
	info, _ := os.Lstat(dstFile)
	if info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSetuid == 0 {
		t.Errorf("expected setuid + 0600 preserved, got %s", info.Mode().String())
	}

	raceSrc := filepath.Join(tmpDir, "race.conf")
	raceDst := filepath.Join(tmpDir, "race_out.conf")
	_ = os.WriteFile(raceSrc, []byte("initial"), 0644)
	staleInfo, _ := os.Lstat(raceSrc)
	_ = os.Remove(raceSrc)
	_ = os.WriteFile(raceSrc, []byte("replaced-longer-content"), 0644)
	if err := copyRegularFile(raceSrc, raceDst, 0644, staleInfo); err == nil || !strings.Contains(err.Error(), "changed during operation") {
		t.Fatalf("expected changed during operation error, got: %v", err)
	}
}

func TestSpecialFilesDoNotBlock(t *testing.T) {
	tmpDir := t.TempDir()
	fifoPath := filepath.Join(tmpDir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		if isPlainTextFile(fifoPath) {
			t.Errorf("expected fifo to be rejected as plain text")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("isPlainTextFile blocked on fifo")
	}
}

func TestDryRunCLIIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := buildTestBinary(t)

	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	_ = os.MkdirAll(filepath.Join(stagedDir, "etc"), 0755)
	_ = os.MkdirAll(filepath.Join(destDir, "etc"), 0755)
	_ = os.WriteFile(filepath.Join(stagedDir, ".gitignore"), []byte("dist/\n"), 0644)
	_ = os.WriteFile(filepath.Join(stagedDir, "etc", "rc.conf"), []byte("hostname=\"web02\"\n"), 0644)
	_ = os.WriteFile(filepath.Join(destDir, "etc", "rc.conf"), []byte("hostname=\"web01\"\n"), 0644)

	outBytes, err := exec.Command(binPath, "--dry-run", stagedDir, destDir).CombinedOutput()
	if err != nil {
		t.Fatalf("cfgmerge --dry-run exited with error: %v\nOutput:\n%s", err, string(outBytes))
	}
	if !strings.Contains(string(outBytes), "rc.conf") || strings.Contains(string(outBytes), ".gitignore") {
		t.Errorf("unexpected dry-run output:\n%s", string(outBytes))
	}
}
