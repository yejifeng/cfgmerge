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
	// os.WriteFile 受 umask 影响可能清掉组写位，需显式 Chmod 确保组可写（0775）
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

	safeTool := filepath.Join(tmpDir, "safetool")
	if err := os.WriteFile(safeTool, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	safeDir := filepath.Join(tmpDir, "safebin")
	if err := os.MkdirAll(safeDir, 0755); err != nil {
		t.Fatal(err)
	}
	safeLink := filepath.Join(safeDir, "safetool")
	if err := os.Symlink(safeTool, safeLink); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", safeDir)
	if got := resolveToolBin("/nonexistent/safetool", "safetool"); got != safeLink {
		t.Errorf("expected safe PATH binary %q, got %q", safeLink, got)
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
	if err := os.WriteFile(emptyFile, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	utf8XML := filepath.Join(tmpDir, "config.xml")
	if err := os.WriteFile(utf8XML, []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root><item>配置</item></root>\n"), 0644); err != nil {
		t.Fatal(err)
	}

	bomXML := filepath.Join(tmpDir, "bom.xml")
	bomData := append([]byte{0xEF, 0xBB, 0xBF}, []byte("<cfg>\t<k>v</k>\r\n</cfg>")...)
	if err := os.WriteFile(bomXML, bomData, 0644); err != nil {
		t.Fatal(err)
	}

	nonUTF8Conf := filepath.Join(tmpDir, "non_utf8.conf")
	if err := os.WriteFile(nonUTF8Conf, []byte("key=\xff\xfe\xfd\n"), 0644); err != nil {
		t.Fatal(err)
	}

	pngFile := filepath.Join(tmpDir, "icon.png")
	if err := os.WriteFile(pngFile, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d}, 0644); err != nil {
		t.Fatal(err)
	}

	nulFile := filepath.Join(tmpDir, "has_nul.conf")
	if err := os.WriteFile(nulFile, []byte("key=val\x00rest"), 0644); err != nil {
		t.Fatal(err)
	}

	linkFile := filepath.Join(tmpDir, "link.txt")
	if err := os.Symlink(utf8XML, linkFile); err != nil {
		t.Fatal(err)
	}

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

func TestIsPlainTextFileOver1MB(t *testing.T) {
	tmpDir := t.TempDir()
	over1MBText := filepath.Join(tmpDir, "over1mb_ok.conf")
	line := []byte("0123456789abcdef0123456789abcdef\n") // 33 bytes
	data := bytes.Repeat(line, (fullTextCheckMax/len(line))+200)
	if err := os.WriteFile(over1MBText, data, 0644); err != nil {
		t.Fatal(err)
	}
	if !isPlainTextFile(over1MBText) {
		t.Errorf("expected >1MB valid text file to be plain text")
	}

	over1MBTailNul := filepath.Join(tmpDir, "over1mb_tail_nul.conf")
	badTail := append(append([]byte(nil), data...), 0x00, 'x')
	if err := os.WriteFile(over1MBTailNul, badTail, 0644); err != nil {
		t.Fatal(err)
	}
	if isPlainTextFile(over1MBTailNul) {
		t.Errorf("expected >1MB file with trailing NUL byte to be non-plain-text")
	}
}

func TestInteractivePromptsActions(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")

	srcNew := filepath.Join(tmpDir, "new.conf")
	dstNew := filepath.Join(destDir, "new.conf")
	if err := os.WriteFile(srcNew, []byte("a=1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// 无效输入 -> 退出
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
	setStdin("?\nq\n")
	out := captureStdout(t, func() {
		if res := handleNewFilePrompt(srcNew, dstNew, destDir, bakDir, session); res != promptAbort {
			t.Errorf("expected promptAbort on q, got %v", res)
		}
	})
	if !strings.Contains(out, "Invalid input") || !strings.Contains(out, "Aborted.") {
		t.Errorf("unexpected output: %q", out)
	}

	// 二进制提示：先查 hash 再跳过
	binDst := filepath.Join(tmpDir, "a.bin")
	binSrc := filepath.Join(tmpDir, "b.bin")
	if err := os.WriteFile(binDst, []byte{0x00, 0x01}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binSrc, []byte{0x00, 0x02}, 0644); err != nil {
		t.Fatal(err)
	}
	setStdin("h\ns\n")
	binOut := captureStdout(t, func() {
		if res := handleBinaryPrompt(binSrc, binDst, destDir, bakDir, session); res != promptNextFile {
			t.Errorf("expected promptNextFile on s, got %v", res)
		}
	})
	if !strings.Contains(binOut, "sha256") || !strings.Contains(binOut, "Skipped") {
		t.Errorf("expected hash and skip in binary prompt output, got: %q", binOut)
	}

	// 文本差异提示：先看 diff 再合并确认安装
	fakeBin := t.TempDir()
	sdiffScript := filepath.Join(fakeBin, "sdiff")
	if err := os.WriteFile(sdiffScript, []byte("#!/bin/sh\necho 'merged=1' > \"$2\"\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	oldSdiff := sdiffBin
	sdiffBin = sdiffScript
	t.Cleanup(func() { sdiffBin = oldSdiff })

	oldDiff := diffBin
	diffScript := filepath.Join(fakeBin, "diff")
	if err := os.WriteFile(diffScript, []byte("#!/bin/sh\necho '-old'\necho '+new'\nexit 1\n"), 0755); err != nil {
		t.Fatal(err)
	}
	diffBin = diffScript
	t.Cleanup(func() { diffBin = oldDiff })

	txtDst := filepath.Join(destDir, "app.conf")
	txtSrc := filepath.Join(tmpDir, "app.conf")
	if err := os.MkdirAll(destDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(txtDst, []byte("old=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(txtSrc, []byte("new=1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	setStdin("d\nm\ny\n")
	txtOut := captureStdout(t, func() {
		if res := handleTextDiffPrompt(txtSrc, txtDst, destDir, bakDir, false, session); res != promptNextFile {
			t.Errorf("expected promptNextFile after merge install, got %v", res)
		}
	})
	if !strings.Contains(txtOut, "Merged Result Preview") {
		t.Errorf("expected merged preview in output, got: %q", txtOut)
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

	if err := os.WriteFile(fileA, []byte("port 22\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("port 22\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileC, []byte("port 80\n"), 0644); err != nil {
		t.Fatal(err)
	}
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

	link1 := filepath.Join(tmpDir, "link1")
	link2 := filepath.Join(tmpDir, "link2")
	link3 := filepath.Join(tmpDir, "link3")
	_ = os.Symlink("/usr/share/zoneinfo/UTC", link1)
	_ = os.Symlink("/usr/share/zoneinfo/UTC", link2)
	_ = os.Symlink("/usr/share/zoneinfo/America/Los_Angeles", link3)

	infoLink1, _ := os.Lstat(link1)
	infoLink2, _ := os.Lstat(link2)
	infoLink3, _ := os.Lstat(link3)

	if !isSameContent(link1, link2, infoLink2) {
		t.Errorf("expected symlinks with identical targets to return true")
	}
	if isSameContent(link1, link3, infoLink3) {
		t.Errorf("expected symlinks with different targets to return false")
	}
	if isSameContent(fileA, link1, infoLink1) {
		t.Errorf("expected regular file vs symlink to return false")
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

	previewOut := captureStdout(t, func() {
		printPreview(srcFile, false)
	})
	for _, want := range []string{
		"[Binary file]",
		"  size   : 7",
		"  sha256 : " + hex.EncodeToString(srcHash[:]),
	} {
		if !strings.Contains(previewOut, want) {
			t.Errorf("expected binary preview output to contain %q, got:\n%s", want, previewOut)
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
	if _, err := os.Lstat(filepath.Join(backupDir, dstNew)); !os.IsNotExist(err) {
		t.Errorf("expected no backup for newly created file")
	}

	srcUpdated := filepath.Join(stagedDir, "sshd_config")
	dstExisting := filepath.Join(destDir, "etc/ssh/sshd_config")
	_ = os.MkdirAll(filepath.Dir(dstExisting), 0755)
	_ = os.WriteFile(dstExisting, []byte("PermitRootLogin yes\n"), 0600)
	_ = os.WriteFile(srcUpdated, []byte("PermitRootLogin prohibit-password\n"), 0644)

	if err := installFile(srcUpdated, dstExisting, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for overwrite: %v", err)
	}
	gotUpdated, _ := os.ReadFile(dstExisting)
	if string(gotUpdated) != "PermitRootLogin prohibit-password\n" {
		t.Errorf("expected updated content, got %q", string(gotUpdated))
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

func TestInstallFileSymlink(t *testing.T) {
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
	gotTarget, _ := os.Readlink(dstLink)
	if gotTarget != "/usr/share/zoneinfo/Asia/Shanghai" {
		t.Errorf("expected symlink target Asia/Shanghai, got %s", gotTarget)
	}
	gotContent, _ := os.ReadFile(filepath.Join(backupDir, dstLink) + ".content")
	if string(gotContent) != "TZif-UTC-old\n" {
		t.Errorf("unexpected content snapshot: %q", string(gotContent))
	}
}

func TestInstallFileOverSymlinkDst(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	targetFile := filepath.Join(destDir, "sites-available", "default")
	_ = os.MkdirAll(filepath.Dir(targetFile), 0755)
	_ = os.WriteFile(targetFile, []byte("server {\n}\n"), 0644)

	linkFile := filepath.Join(destDir, "sites-enabled", "default")
	_ = os.MkdirAll(filepath.Dir(linkFile), 0755)
	_ = os.Symlink(filepath.Join("..", "sites-available", "default"), linkFile)

	srcFile := filepath.Join(tmpDir, "staged-default")
	_ = os.WriteFile(srcFile, []byte("server {\n listen 443;\n}\n"), 0644)

	if err := installFile(srcFile, linkFile, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}
	got, _ := os.ReadFile(linkFile)
	if string(got) != "server {\n listen 443;\n}\n" {
		t.Errorf("unexpected installed content: %q", string(got))
	}
	gotTarget, _ := os.ReadFile(targetFile)
	if string(gotTarget) != "server {\n}\n" {
		t.Errorf("symlink target was clobbered: %q", string(gotTarget))
	}
}

func TestInstallFileAtomicReplace(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	dstFile := filepath.Join(destDir, "etc", "app.conf")
	_ = os.MkdirAll(filepath.Dir(dstFile), 0755)
	_ = os.WriteFile(dstFile, []byte("old=1\n"), 0644)

	srcFile := filepath.Join(tmpDir, "staged.conf")
	_ = os.WriteFile(srcFile, []byte("new=1\n"), 0644)

	if err := installFile(srcFile, dstFile, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}
	entries, _ := os.ReadDir(filepath.Dir(dstFile))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".cfgmerge.tmp.") {
			t.Errorf("leftover temp file after install: %s", e.Name())
		}
	}
}

func TestInstallFilePreservesSpecialBits(t *testing.T) {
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
}

func TestCopyRegularFileRejectsChangedSource(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "src.conf")
	dstFile := filepath.Join(tmpDir, "dst.conf")
	_ = os.WriteFile(srcFile, []byte("initial"), 0644)
	staleInfo, _ := os.Lstat(srcFile)
	_ = os.Remove(srcFile)
	_ = os.WriteFile(srcFile, []byte("replaced-longer-content"), 0644)

	if err := copyRegularFile(srcFile, dstFile, 0644, staleInfo); err == nil || !strings.Contains(err.Error(), "changed during operation") {
		t.Fatalf("expected changed during operation error, got: %v", err)
	}
}

func TestValidateRelPathAndEnsureDirNoSymlink(t *testing.T) {
	if err := validateRelPath("etc/app.conf"); err != nil {
		t.Errorf("expected valid rel path to pass, got: %v", err)
	}
	for _, bad := range []string{"", ".", "..", "../etc/passwd", "/etc/passwd"} {
		if err := validateRelPath(bad); err == nil {
			t.Errorf("expected invalid rel path %q to fail", bad)
		}
	}

	tmpDir := t.TempDir()
	baseDir := filepath.Join(tmpDir, "base")
	if err := ensureDirNoSymlink(baseDir, "a/b/c", 0755); err != nil {
		t.Fatalf("expected nested dir creation to succeed: %v", err)
	}
}

func TestSpecialFilesDoNotBlockOrClobber(t *testing.T) {
	tmpDir := t.TempDir()
	backupDir := filepath.Join(tmpDir, "backups")

	fifoPath := filepath.Join(tmpDir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}

	srcFile := filepath.Join(tmpDir, "staged.conf")
	_ = os.WriteFile(srcFile, []byte("data\n"), 0644)

	infoFifo, _ := os.Lstat(fifoPath)
	if isSameContent(srcFile, fifoPath, infoFifo) {
		t.Errorf("expected regular file vs fifo to be treated as different")
	}
	if err := installFile(srcFile, fifoPath, tmpDir, backupDir); err == nil {
		t.Errorf("expected installFile to refuse backing up a special file")
	}
}

func runWithinTimeout(t *testing.T, timeout time.Duration, name string, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatalf("%s did not return within %s (blocked on special file?)", name, timeout)
	}
}

func TestFifoDoesNotBlockReaders(t *testing.T) {
	tmpDir := t.TempDir()
	fifoPath := filepath.Join(tmpDir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	runWithinTimeout(t, 5*time.Second, "isPlainTextFile(fifo)", func() {
		if isPlainTextFile(fifoPath) {
			t.Errorf("expected fifo to be rejected as plain text")
		}
	})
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
