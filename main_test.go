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

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", dir, err)
	}
}

func mustWrite(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	return data
}

func withStdin(t *testing.T, input string, fn func()) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() {
		os.Stdin = orig
		_ = r.Close()
	})
	if _, err := w.Write([]byte(input)); err != nil {
		t.Fatalf("write stdin: %v", err)
	}
	_ = w.Close()
	fn()
}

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

func TestResolveToolBinWritableAndSymlinkRejected(t *testing.T) {
	tmpDir := t.TempDir()
	fakeDir := filepath.Join(tmpDir, "bin")
	mustMkdir(t, fakeDir)

	writableTool := filepath.Join(fakeDir, "faketool_writable")
	mustWrite(t, writableTool, []byte("#!/bin/sh\nexit 0\n"), 0755)
	// WriteFile 受 umask（如 0022）影响，需显式 Chmod 0775 才能测出组可写拦截
	if err := os.Chmod(writableTool, 0775); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeDir)

	var resolved string
	errOut := captureStderr(t, func() {
		resolved = resolveToolBin("/nonexistent/faketool_writable", "faketool_writable")
	})
	if resolved != "/nonexistent/faketool_writable" {
		t.Errorf("expected fallback when PATH binary is group-writable, got %q", resolved)
	}
	if !strings.Contains(errOut, "possible PATH hijack") {
		t.Errorf("expected PATH hijack warning on stderr, got: %q", errOut)
	}

	realTarget := filepath.Join(tmpDir, "real_tool")
	mustWrite(t, realTarget, []byte("#!/bin/sh\nexit 0\n"), 0755)
	linkTool := filepath.Join(fakeDir, "faketool_link")
	if err := os.Symlink(realTarget, linkTool); err != nil {
		t.Fatal(err)
	}
	errOutLink := captureStderr(t, func() {
		resolved = resolveToolBin("/nonexistent/faketool_link", "faketool_link")
	})
	if resolved != "/nonexistent/faketool_link" {
		t.Errorf("expected fallback when PATH binary is symlink, got %q", resolved)
	}
	if !strings.Contains(errOutLink, "symlink binary not allowed") {
		t.Errorf("expected symlink rejection warning on stderr, got: %q", errOutLink)
	}
}

func TestResolveBackupPathValidation(t *testing.T) {
	bakRoot := "/var/backups/cfgmerge/run1"
	got, err := resolveBackupPath(bakRoot, "/etc/nginx/nginx.conf")
	if err != nil || got != "/var/backups/cfgmerge/run1/etc/nginx/nginx.conf" {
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
		if mergedTmp != "" {
			_ = os.Remove(mergedTmp)
		}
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
	mustWrite(t, script, []byte("#!/bin/sh\nexit 0\n"), 0755)
	oldBin := sdiffBin
	sdiffBin = script
	t.Cleanup(func() { sdiffBin = oldBin })

	mergedTmp, ok := runSdiffMerge("/nonexistent/old.conf", "/nonexistent/new.conf", nil)
	if !ok {
		t.Fatalf("expected empty merge result to be treated as success (installable)")
	}
	t.Cleanup(func() { _ = os.Remove(mergedTmp) })
	info, err := os.Stat(mergedTmp)
	if err != nil {
		t.Fatalf("expected merged temp file to exist: %v", err)
	}
	if info.Size() != 0 {
		t.Errorf("expected empty merged file, got %d bytes", info.Size())
	}
}

func TestIsPlainTextFile(t *testing.T) {
	tmpDir := t.TempDir()

	emptyFile := filepath.Join(tmpDir, "empty.txt")
	mustWrite(t, emptyFile, []byte{}, 0644)

	utf8XML := filepath.Join(tmpDir, "config.xml")
	mustWrite(t, utf8XML, []byte("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<root><item>配置</item></root>\n"), 0644)

	bomXML := filepath.Join(tmpDir, "bom.xml")
	mustWrite(t, bomXML, append([]byte{0xEF, 0xBB, 0xBF}, []byte("<cfg>\t<k>v</k>\r\n</cfg>")...), 0644)

	nonUTF8Conf := filepath.Join(tmpDir, "non_utf8.conf")
	mustWrite(t, nonUTF8Conf, []byte("key=\xff\xfe\xfd\n"), 0644)

	pngFile := filepath.Join(tmpDir, "icon.png")
	mustWrite(t, pngFile, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0x00, 0x00, 0x00, 0x0d}, 0644)

	nulFile := filepath.Join(tmpDir, "has_nul.conf")
	mustWrite(t, nulFile, []byte("key=val\x00rest"), 0644)

	linkFile := filepath.Join(tmpDir, "link.txt")
	if err := os.Symlink(utf8XML, linkFile); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		path string
		want bool
		desc string
	}{
		{emptyFile, true, "empty file"},
		{utf8XML, true, "UTF-8 XML file"},
		{bomXML, true, "UTF-8 BOM XML file"},
		{nonUTF8Conf, false, "invalid UTF-8 bytes with .conf suffix"},
		{pngFile, false, "PNG file"},
		{nulFile, false, "file containing NUL byte"},
		{linkFile, false, "symlink"},
	}

	for _, tc := range cases {
		if got := isPlainTextFile(tc.path); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.desc, got, tc.want)
		}
	}
}

func TestInteractivePromptsActions(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")
	session := &mergeSession{}

	srcNew := filepath.Join(tmpDir, "new.conf")
	dstNew := filepath.Join(destDir, "new.conf")
	mustWrite(t, srcNew, []byte("a=1\n"), 0644)

	withStdin(t, "?\nq\n", func() {
		if res := handleNewFilePrompt(srcNew, dstNew, destDir, bakDir, session); res != promptAbort {
			t.Errorf("expected promptAbort on q, got %v", res)
		}
	})

	binDst := filepath.Join(tmpDir, "a.bin")
	binSrc := filepath.Join(tmpDir, "b.bin")
	mustWrite(t, binDst, []byte{0x00, 0x01}, 0644)
	mustWrite(t, binSrc, []byte{0x00, 0x02}, 0644)
	dstInfo, err := os.Lstat(binDst)
	if err != nil {
		t.Fatal(err)
	}
	srcInfo, err := os.Lstat(binSrc)
	if err != nil {
		t.Fatal(err)
	}
	withStdin(t, "h\ns\n", func() {
		res := handleBinaryPrompt(
			binSrc,
			binDst,
			destDir,
			bakDir,
			&fileInspectMeta{info: dstInfo, isText: false},
			&fileInspectMeta{info: srcInfo, isText: false},
			session,
		)
		if res != promptNextFile {
			t.Errorf("expected promptNextFile on s, got %v", res)
		}
	})

	fakeBin := t.TempDir()
	sdiffScript := filepath.Join(fakeBin, "sdiff")
	mustWrite(t, sdiffScript, []byte("#!/bin/sh\necho 'merged=1' > \"$2\"\nexit 0\n"), 0755)
	oldSdiff := sdiffBin
	sdiffBin = sdiffScript
	t.Cleanup(func() { sdiffBin = oldSdiff })

	diffScript := filepath.Join(fakeBin, "diff")
	mustWrite(t, diffScript, []byte("#!/bin/sh\necho '-old'\necho '+new'\nexit 1\n"), 0755)
	oldDiff := diffBin
	diffBin = diffScript
	t.Cleanup(func() { diffBin = oldDiff })

	mustMkdir(t, destDir)
	txtDst := filepath.Join(destDir, "app.conf")
	txtSrc := filepath.Join(tmpDir, "app.conf")
	mustWrite(t, txtDst, []byte("old=1\n"), 0644)
	mustWrite(t, txtSrc, []byte("new=1\n"), 0644)

	withStdin(t, "d\nm\ny\n", func() {
		if res := handleTextDiffPrompt(txtSrc, txtDst, destDir, bakDir, false, session); res != promptNextFile {
			t.Errorf("expected promptNextFile after merge install, got %v", res)
		}
	})
	if gotMerged := string(mustRead(t, txtDst)); gotMerged != "merged=1\n" {
		t.Errorf("expected merged content installed, got %q", gotMerged)
	}
}

func TestIsSameContentWithMeta(t *testing.T) {
	tmpDir := t.TempDir()

	fileA := filepath.Join(tmpDir, "a.conf")
	fileB := filepath.Join(tmpDir, "b.conf")
	fileC := filepath.Join(tmpDir, "c.conf")
	fileD := filepath.Join(tmpDir, "d.conf")
	mustWrite(t, fileA, []byte("port 22\n"), 0644)
	mustWrite(t, fileB, []byte("port 22\n"), 0644)
	mustWrite(t, fileC, []byte("port 80\n"), 0644)
	mustWrite(t, fileD, []byte("port 2222\n"), 0644)

	binSame1 := filepath.Join(tmpDir, "bin_same_1.dat")
	binSame2 := filepath.Join(tmpDir, "bin_same_2.dat")
	binDiff := filepath.Join(tmpDir, "bin_diff.dat")
	mustWrite(t, binSame1, []byte{0x00, 0x10, 0x20, 0x30, 0x80}, 0644)
	mustWrite(t, binSame2, []byte{0x00, 0x10, 0x20, 0x30, 0x80}, 0644)
	mustWrite(t, binDiff, []byte{0x00, 0x10, 0x20, 0x30, 0x81}, 0644)

	cases := []struct {
		src    string
		dst    string
		isText bool
		want   bool
		desc   string
	}{
		{fileA, fileB, true, true, "identical text files"},
		{fileA, fileC, true, false, "same-size text files with different content"},
		{fileA, fileD, true, false, "different-size text files"},
		{binSame1, binSame2, false, true, "identical binary files"},
		{binSame1, binDiff, false, false, "different binary files"},
	}

	for _, tc := range cases {
		infoSrc, err := os.Lstat(tc.src)
		if err != nil {
			t.Fatal(err)
		}
		infoDst, err := os.Lstat(tc.dst)
		if err != nil {
			t.Fatal(err)
		}
		mSrc := &fileInspectMeta{info: infoSrc, isText: tc.isText}
		mDst := &fileInspectMeta{info: infoDst, isText: tc.isText}
		if got := isSameContentWithMeta(tc.src, tc.dst, mSrc, mDst); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.desc, got, tc.want)
		}
	}
}

func TestBinaryComparisonAndPreviewFormat(t *testing.T) {
	tmpDir := t.TempDir()

	dstData := []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x01}
	srcData := []byte{0x89, 0x50, 0x4e, 0x47, 0x00, 0x02, 0x03}

	dstFile := filepath.Join(tmpDir, "dst.png")
	srcFile := filepath.Join(tmpDir, "src.png")
	mustWrite(t, dstFile, dstData, 0644)
	mustWrite(t, srcFile, srcData, 0644)

	dstHash := sha256.Sum256(dstData)
	srcHash := sha256.Sum256(srcData)

	out := captureStdout(t, func() {
		printBinaryComparisonWithMeta(dstFile, srcFile, nil, nil)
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
	mustMkdir(t, stagedDir)

	srcNew := filepath.Join(stagedDir, "nginx.conf")
	dstNew := filepath.Join(destDir, "usr/local/etc/nginx/nginx.conf")
	mustWrite(t, srcNew, []byte("worker_processes auto;\n"), 0644)

	if err := installFile(srcNew, dstNew, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for new file: %v", err)
	}
	if gotNew := string(mustRead(t, dstNew)); gotNew != "worker_processes auto;\n" {
		t.Errorf("unexpected installed content: %q", gotNew)
	}

	srcUpdated := filepath.Join(stagedDir, "sshd_config")
	dstExisting := filepath.Join(destDir, "etc/ssh/sshd_config")
	mustMkdir(t, filepath.Dir(dstExisting))
	mustWrite(t, dstExisting, []byte("PermitRootLogin yes\n"), 0600)
	mustWrite(t, srcUpdated, []byte("PermitRootLogin prohibit-password\n"), 0644)

	if err := installFile(srcUpdated, dstExisting, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for overwrite: %v", err)
	}
	infoExisting, err := os.Lstat(dstExisting)
	if err != nil {
		t.Fatal(err)
	}
	if infoExisting.Mode().Perm() != 0600 {
		t.Errorf("expected original permissions 0600 to be preserved, got %04o", infoExisting.Mode().Perm())
	}
	if gotBackup := string(mustRead(t, filepath.Join(backupDir, dstExisting))); gotBackup != "PermitRootLogin yes\n" {
		t.Errorf("backup content mismatch: got %q", gotBackup)
	}
}

func TestInstallFileBackupCollisionAndSymlinkDirRejected(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	outsideDir := filepath.Join(tmpDir, "outside")
	mustMkdir(t, outsideDir)

	dstFile := filepath.Join(destDir, "etc", "app.conf")
	mustMkdir(t, filepath.Dir(dstFile))
	mustWrite(t, dstFile, []byte("v1\n"), 0644)
	srcFile := filepath.Join(tmpDir, "staged.conf")
	mustWrite(t, srcFile, []byte("v2\n"), 0644)

	if err := installFile(srcFile, dstFile, destDir, backupDir); err != nil {
		t.Fatalf("first installFile failed: %v", err)
	}
	if err := installFile(srcFile, dstFile, destDir, backupDir); err == nil || !strings.Contains(err.Error(), "backup already exists") {
		t.Fatalf("expected backup collision error, got: %v", err)
	}

	symlinkParent := filepath.Join(destDir, "linked_etc")
	if err := os.Symlink(outsideDir, symlinkParent); err != nil {
		t.Fatal(err)
	}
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
	mustMkdir(t, stagedDir)
	mustMkdir(t, destDir)

	srcLink := filepath.Join(stagedDir, "localtime")
	dstLink := filepath.Join(destDir, "localtime")
	targetFile := filepath.Join(tmpDir, "zoneinfo-UTC")
	mustWrite(t, targetFile, []byte("TZif-UTC-old\n"), 0644)
	if err := os.Symlink(targetFile, dstLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/Asia/Shanghai", srcLink); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcLink, dstLink, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for symlink: %v", err)
	}
	if gotContent := string(mustRead(t, filepath.Join(backupDir, dstLink)+".content")); gotContent != "TZif-UTC-old\n" {
		t.Errorf("unexpected content snapshot: %q", gotContent)
	}

	availFile := filepath.Join(destDir, "sites-available", "default")
	enabledLink := filepath.Join(destDir, "sites-enabled", "default")
	mustMkdir(t, filepath.Dir(availFile))
	mustMkdir(t, filepath.Dir(enabledLink))
	mustWrite(t, availFile, []byte("server {\n}\n"), 0644)
	if err := os.Symlink(filepath.Join("..", "sites-available", "default"), enabledLink); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "staged-default")
	mustWrite(t, srcFile, []byte("server {\n listen 443;\n}\n"), 0644)
	if err := installFile(srcFile, enabledLink, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed over symlink dst: %v", err)
	}
	if gotAvail := string(mustRead(t, availFile)); gotAvail != "server {\n}\n" {
		t.Errorf("symlink target was clobbered: %q", gotAvail)
	}
}

func TestInstallFilePreservesSpecialBitsAndRejectsChangedSrc(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	dstFile := filepath.Join(destDir, "etc", "special.conf")
	mustMkdir(t, filepath.Dir(dstFile))
	mustWrite(t, dstFile, []byte("old\n"), 0600)
	if err := os.Chmod(dstFile, 0o600|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "staged.conf")
	mustWrite(t, srcFile, []byte("new\n"), 0644)

	if err := installFile(srcFile, dstFile, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}
	info, err := os.Lstat(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSetuid == 0 {
		t.Errorf("expected setuid + 0600 preserved, got %s", info.Mode().String())
	}

	raceSrc := filepath.Join(tmpDir, "race.conf")
	raceDst := filepath.Join(tmpDir, "race_out.conf")
	mustWrite(t, raceSrc, []byte("initial"), 0644)
	staleInfo, err := os.Lstat(raceSrc)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(raceSrc)
	mustWrite(t, raceSrc, []byte("replaced-longer-content"), 0644)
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
	mustMkdir(t, filepath.Join(stagedDir, "etc"))
	mustMkdir(t, filepath.Join(destDir, "etc"))
	mustWrite(t, filepath.Join(stagedDir, ".gitignore"), []byte("dist/\n"), 0644)
	mustWrite(t, filepath.Join(stagedDir, "etc", "rc.conf"), []byte("hostname=\"web02\"\n"), 0644)
	mustWrite(t, filepath.Join(destDir, "etc", "rc.conf"), []byte("hostname=\"web01\"\n"), 0644)

	outBytes, err := exec.Command(binPath, "--dry-run", stagedDir, destDir).CombinedOutput()
	if err != nil {
		t.Fatalf("cfgmerge --dry-run exited with error: %v\nOutput:\n%s", err, string(outBytes))
	}
	if !strings.Contains(string(outBytes), "rc.conf") || strings.Contains(string(outBytes), ".gitignore") {
		t.Errorf("unexpected dry-run output:\n%s", string(outBytes))
	}
}
