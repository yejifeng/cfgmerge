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

// captureFile 在 goroutine 中并发读取管道，避免被捕获输出超过 64KB 管道缓冲区时死锁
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

// buildTestBinary 构建一次当前包的 CLI 二进制，供各 e2e 测试复用（按需构建，纯单元测试不付出该成本）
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

func TestIsPlainTextFileLargeTailBinary(t *testing.T) {
	tmpDir := t.TempDir()
	largeWithTailNul := filepath.Join(tmpDir, "tail_nul.conf")
	prefix := bytes.Repeat([]byte("line=ok\n"), 2000) // ~16KB
	tail := append(bytes.Repeat([]byte("a"), 200), 0x00, 'b')
	data := append(prefix, tail...)
	if err := os.WriteFile(largeWithTailNul, data, 0644); err != nil {
		t.Fatal(err)
	}
	if isPlainTextFile(largeWithTailNul) {
		t.Errorf("expected large file with NUL byte near tail to be detected as non-plain-text")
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
	// Same byte length (8 bytes), different content
	if err := os.WriteFile(fileC, []byte("port 80\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Different byte length
	if err := os.WriteFile(fileD, []byte("port 2222\n"), 0644); err != nil {
		t.Fatal(err)
	}

	infoB, err := os.Lstat(fileB)
	if err != nil {
		t.Fatal(err)
	}
	infoC, err := os.Lstat(fileC)
	if err != nil {
		t.Fatal(err)
	}
	infoD, err := os.Lstat(fileD)
	if err != nil {
		t.Fatal(err)
	}

	if !isSameContent(fileA, fileB, infoB) {
		t.Errorf("expected identical files to return true")
	}
	if isSameContent(fileA, fileC, infoC) {
		t.Errorf("expected same-size files with different content to return false")
	}
	if isSameContent(fileA, fileD, infoD) {
		t.Errorf("expected different-size files to return false")
	}

	// Binary files: identical SHA-256 vs different SHA-256
	binSame1 := filepath.Join(tmpDir, "bin_same_1.dat")
	binSame2 := filepath.Join(tmpDir, "bin_same_2.dat")
	binDiff := filepath.Join(tmpDir, "bin_diff.dat")
	if err := os.WriteFile(binSame1, []byte{0x00, 0x10, 0x20, 0x30, 0x80}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binSame2, []byte{0x00, 0x10, 0x20, 0x30, 0x80}, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binDiff, []byte{0x00, 0x10, 0x20, 0x30, 0x81}, 0644); err != nil {
		t.Fatal(err)
	}

	infoBinSame2, err := os.Lstat(binSame2)
	if err != nil {
		t.Fatal(err)
	}
	infoBinDiff, err := os.Lstat(binDiff)
	if err != nil {
		t.Fatal(err)
	}

	if !isSameContent(binSame1, binSame2, infoBinSame2) {
		t.Errorf("expected binary files with identical sha256 to return true")
	}
	if isSameContent(binSame1, binDiff, infoBinDiff) {
		t.Errorf("expected binary files with different sha256 to return false")
	}

	// Symlink comparison
	link1 := filepath.Join(tmpDir, "link1")
	link2 := filepath.Join(tmpDir, "link2")
	link3 := filepath.Join(tmpDir, "link3")
	if err := os.Symlink("/usr/share/zoneinfo/UTC", link1); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/UTC", link2); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/America/Los_Angeles", link3); err != nil {
		t.Fatal(err)
	}

	infoLink1, err := os.Lstat(link1)
	if err != nil {
		t.Fatal(err)
	}
	infoLink2, err := os.Lstat(link2)
	if err != nil {
		t.Fatal(err)
	}
	infoLink3, err := os.Lstat(link3)
	if err != nil {
		t.Fatal(err)
	}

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
	if err := os.WriteFile(dstFile, dstData, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcFile, srcData, 0644); err != nil {
		t.Fatal(err)
	}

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

	if err := os.MkdirAll(stagedDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Test installing a brand new file into a nested path
	srcNew := filepath.Join(stagedDir, "nginx.conf")
	dstNew := filepath.Join(destDir, "usr/local/etc/nginx/nginx.conf")
	if err := os.WriteFile(srcNew, []byte("worker_processes auto;\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcNew, dstNew, destDir, backupDir); err != nil {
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

	if err := installFile(srcUpdated, dstExisting, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed for overwrite: %v", err)
	}

	// Verify updated content
	gotUpdated, err := os.ReadFile(dstExisting)
	if err != nil {
		t.Fatalf("failed to read updated file: %v", err)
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

func TestInstallFileBackupCollisionAndSymlinkDirRejected(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	outsideDir := filepath.Join(tmpDir, "outside")
	if err := os.MkdirAll(outsideDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. 备份路径已存在时必须拒绝覆盖
	dstFile := filepath.Join(destDir, "etc", "app.conf")
	if err := os.MkdirAll(filepath.Dir(dstFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstFile, []byte("v1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	srcFile := filepath.Join(tmpDir, "staged.conf")
	if err := os.WriteFile(srcFile, []byte("v2\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcFile, dstFile, destDir, backupDir); err != nil {
		t.Fatalf("first installFile failed: %v", err)
	}
	if err := installFile(srcFile, dstFile, destDir, backupDir); err == nil || !strings.Contains(err.Error(), "backup already exists") {
		t.Fatalf("expected backup collision error on second install to same backupDir, got: %v", err)
	}

	// 2. 目标父目录为符号链接时必须拒绝穿越
	symlinkParent := filepath.Join(destDir, "linked_etc")
	if err := os.Symlink(outsideDir, symlinkParent); err != nil {
		t.Fatal(err)
	}
	escapedDst := filepath.Join(symlinkParent, "escape.conf")
	if err := installFile(srcFile, escapedDst, destDir, backupDir); err == nil || !strings.Contains(err.Error(), "symlink directory") {
		t.Fatalf("expected symlink directory traversal to be rejected, got: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(outsideDir, "escape.conf")); !os.IsNotExist(err) {
		t.Errorf("file must not be written outside via symlink parent directory")
	}
}

func TestInstallFileSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	if err := os.MkdirAll(stagedDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(destDir, 0755); err != nil {
		t.Fatal(err)
	}

	srcLink := filepath.Join(stagedDir, "localtime")
	dstLink := filepath.Join(destDir, "localtime")

	// 目标链接指向本目录下的真实文件，便于验证内容快照
	targetFile := filepath.Join(tmpDir, "zoneinfo-UTC")
	if err := os.WriteFile(targetFile, []byte("TZif-UTC-old\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(targetFile, dstLink); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/share/zoneinfo/Asia/Shanghai", srcLink); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcLink, dstLink, destDir, backupDir); err != nil {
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
	if bakTarget != targetFile {
		t.Errorf("expected backed up symlink target %s, got %s", targetFile, bakTarget)
	}

	// 备份应包含链接目标当时的内容快照
	contentFile := bakLink + ".content"
	gotContent, err := os.ReadFile(contentFile)
	if err != nil {
		t.Fatalf("expected symlink target content snapshot at %s: %v", contentFile, err)
	}
	if string(gotContent) != "TZif-UTC-old\n" {
		t.Errorf("unexpected content snapshot: %q", string(gotContent))
	}
}

func TestInstallFileOverSymlinkDst(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	targetFile := filepath.Join(destDir, "sites-available", "default")
	if err := os.MkdirAll(filepath.Dir(targetFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(targetFile, []byte("server {\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}

	linkFile := filepath.Join(destDir, "sites-enabled", "default")
	if err := os.MkdirAll(filepath.Dir(linkFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "sites-available", "default"), linkFile); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "staged-default")
	if err := os.WriteFile(srcFile, []byte("server {\n listen 443;\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcFile, linkFile, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}

	if _, err := os.Readlink(linkFile); err == nil {
		t.Errorf("expected dst to be replaced by a regular file, but it is still a symlink")
	}
	got, err := os.ReadFile(linkFile)
	if err != nil {
		t.Fatalf("expected regular file at dst, read failed: %v", err)
	}
	if string(got) != "server {\n listen 443;\n}\n" {
		t.Errorf("unexpected installed content: %q", string(got))
	}

	// 链接指向的原文件不能被穿透写入
	gotTarget, err := os.ReadFile(targetFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotTarget) != "server {\n}\n" {
		t.Errorf("symlink target was clobbered through the link: %q", string(gotTarget))
	}

	// 备份中应保存链接本身（含原指向），而非穿透后的目标内容
	bakTarget, err := os.Readlink(filepath.Join(backupDir, linkFile))
	if err != nil {
		t.Fatalf("expected symlink backup of original link: %v", err)
	}
	if bakTarget != filepath.Join("..", "sites-available", "default") {
		t.Errorf("expected backup symlink to point to ../sites-available/default, got %s", bakTarget)
	}
}

func TestInstallFileAtomicReplace(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	dstFile := filepath.Join(destDir, "etc", "app.conf")
	if err := os.MkdirAll(filepath.Dir(dstFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstFile, []byte("old=1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "staged.conf")
	if err := os.WriteFile(srcFile, []byte("new=1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcFile, dstFile, destDir, backupDir); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}

	got, err := os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "new=1\n" {
		t.Errorf("unexpected installed content: %q", string(got))
	}

	entries, err := os.ReadDir(filepath.Dir(dstFile))
	if err != nil {
		t.Fatal(err)
	}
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
	if err := os.MkdirAll(filepath.Dir(dstFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstFile, []byte("old\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// 注意：os.FileMode 的 setuid 是 ModeSetuid 标志位，不能直接写裸八进制 0o4000
	if err := os.Chmod(dstFile, 0o600|os.ModeSetuid); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "staged.conf")
	if err := os.WriteFile(srcFile, []byte("new\n"), 0644); err != nil {
		t.Fatal(err)
	}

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

	bakInfo, err := os.Lstat(filepath.Join(backupDir, dstFile))
	if err != nil {
		t.Fatal(err)
	}
	if bakInfo.Mode()&os.ModeSetuid == 0 {
		t.Errorf("expected backup to keep setuid bit, got %s", bakInfo.Mode().String())
	}
}

func TestCopyRegularFileRejectsChangedSource(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "src.conf")
	dstFile := filepath.Join(tmpDir, "dst.conf")
	if err := os.WriteFile(srcFile, []byte("initial"), 0644); err != nil {
		t.Fatal(err)
	}
	staleInfo, err := os.Lstat(srcFile)
	if err != nil {
		t.Fatal(err)
	}
	// 替换为不同 inode / 大小的新文件模拟并发替换
	if err := os.Remove(srcFile); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcFile, []byte("replaced-longer-content"), 0644); err != nil {
		t.Fatal(err)
	}

	err = copyRegularFile(srcFile, dstFile, 0644, staleInfo)
	if err == nil || !strings.Contains(err.Error(), "changed during operation") {
		t.Fatalf("expected changed during operation error, got: %v", err)
	}
	if _, statErr := os.Lstat(dstFile); !os.IsNotExist(statErr) {
		t.Errorf("dstFile must not be created when copyRegularFile rejects changed source")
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
	info, err := os.Stat(filepath.Join(baseDir, "a/b/c"))
	if err != nil || !info.IsDir() {
		t.Fatalf("expected directory a/b/c to exist, err=%v", err)
	}

	fileAsComponent := filepath.Join(baseDir, "a", "not_dir")
	if err := os.WriteFile(fileAsComponent, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := ensureDirNoSymlink(baseDir, "a/not_dir/sub", 0755); err == nil {
		t.Errorf("expected error when path component is a regular file")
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
	if err := os.WriteFile(srcFile, []byte("data\n"), 0644); err != nil {
		t.Fatal(err)
	}

	infoFifo, err := os.Lstat(fifoPath)
	if err != nil {
		t.Fatal(err)
	}

	// 目标为 FIFO：比较不得阻塞读打开，直接判定为不同
	if isSameContent(srcFile, fifoPath, infoFifo) {
		t.Errorf("expected regular file vs fifo to be treated as different")
	}

	out := captureStdout(t, func() {
		printHashInfo("Check", fifoPath)
	})
	if !strings.Contains(out, "special file") {
		t.Errorf("expected special-file notice in hash info, got:\n%s", out)
	}

	// 预览阶段同样不得阻塞或读取特殊文件
	previewOut := captureStdout(t, func() {
		printPreview(fifoPath, false)
	})
	if !strings.Contains(previewOut, "[Special file]") {
		t.Errorf("expected special-file notice in preview, got:\n%s", previewOut)
	}

	// 安装到 FIFO 目标：备份阶段拒绝特殊文件，不阻塞、不破坏
	if err := installFile(srcFile, fifoPath, tmpDir, backupDir); err == nil {
		t.Errorf("expected installFile to refuse backing up a special file")
	} else if !strings.Contains(err.Error(), "special file") {
		t.Errorf("unexpected error: %v", err)
	}

	// 暂存源为 FIFO：安装阶段拒绝
	if err := installFile(fifoPath, filepath.Join(tmpDir, "out.conf"), tmpDir, backupDir); err == nil {
		t.Errorf("expected installFile to refuse installing a special file as source")
	} else if !strings.Contains(err.Error(), "special file") {
		t.Errorf("unexpected error: %v", err)
	}
}

// runWithinTimeout 在独立 goroutine 中运行 fn，超过 timeout 未返回则判定为阻塞。
// 用于回归“open 无写者 FIFO 永久阻塞”类问题；阻塞的 goroutine 滞留到测试进程退出时回收。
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

	runWithinTimeout(t, 5*time.Second, "sha256File(fifo)", func() {
		if _, err := sha256File(fifoPath); err == nil {
			t.Errorf("expected sha256File on fifo to fail, got nil error")
		}
	})

	runWithinTimeout(t, 5*time.Second, "openRegularFile(fifo)", func() {
		f, err := openRegularFile(fifoPath)
		if err == nil {
			f.Close()
			t.Errorf("expected openRegularFile on fifo to fail")
		} else if !strings.Contains(err.Error(), "not a regular file") {
			t.Errorf("unexpected error: %v", err)
		}
	})

	// copyRegularFile 的源被换成 FIFO：报错返回且不得在目标路径留下半成品
	dst := filepath.Join(tmpDir, "copied.bin")
	runWithinTimeout(t, 5*time.Second, "copyRegularFile(fifo src)", func() {
		if err := copyRegularFile(fifoPath, dst, 0644, nil); err == nil {
			t.Errorf("expected copyRegularFile with fifo source to fail")
		}
	})
	if _, err := os.Lstat(dst); !os.IsNotExist(err) {
		t.Errorf("copyRegularFile must not create dst when source open fails")
	}
}

func TestSymlinkSnapshotStreamsTargetContent(t *testing.T) {
	tmpDir := t.TempDir()
	backupDir := filepath.Join(tmpDir, "backups")
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 目标体积超过 io.Copy 的 32KB 单次缓冲，验证流式复制内容完整
	target := filepath.Join(tmpDir, "target.conf")
	want := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	if err := os.WriteFile(target, want, 0644); err != nil {
		t.Fatal(err)
	}

	srcLink := filepath.Join(tmpDir, "service.link")
	if err := os.Symlink(target, srcLink); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(srcLink)
	if err != nil {
		t.Fatal(err)
	}

	bakLink := filepath.Join(backupDir, "service.link")
	runWithinTimeout(t, 5*time.Second, "copyEntry(symlink)", func() {
		if err := copyEntry(srcLink, bakLink, info); err != nil {
			t.Errorf("copyEntry failed: %v", err)
		}
	})

	if bakTarget, err := os.Readlink(bakLink); err != nil || bakTarget != target {
		t.Errorf("expected backup link -> %s, got %q (err: %v)", target, bakTarget, err)
	}
	snap, err := os.ReadFile(bakLink + ".content")
	if err != nil {
		t.Fatalf("expected .content snapshot: %v", err)
	}
	if !bytes.Equal(snap, want) {
		t.Errorf("snapshot content mismatch: got %d bytes, want %d bytes", len(snap), len(want))
	}
}

func TestSymlinkSnapshotSkipsFifoTarget(t *testing.T) {
	tmpDir := t.TempDir()
	backupDir := filepath.Join(tmpDir, "backups")
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		t.Fatal(err)
	}

	fifoPath := filepath.Join(tmpDir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}

	srcLink := filepath.Join(tmpDir, "service.link")
	if err := os.Symlink(fifoPath, srcLink); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(srcLink)
	if err != nil {
		t.Fatal(err)
	}

	bakLink := filepath.Join(backupDir, "service.link")
	runWithinTimeout(t, 5*time.Second, "copyEntry(symlink->fifo)", func() {
		if err := copyEntry(srcLink, bakLink, info); err != nil {
			t.Errorf("copyEntry failed: %v", err)
		}
	})

	if bakTarget, err := os.Readlink(bakLink); err != nil || bakTarget != fifoPath {
		t.Errorf("expected backup link -> %s, got %q (err: %v)", fifoPath, bakTarget, err)
	}
	if _, err := os.Lstat(bakLink + ".content"); !os.IsNotExist(err) {
		t.Errorf("fifo target must not produce a .content snapshot")
	}
}

func TestInstallFileDanglingSymlinkDst(t *testing.T) {
	tmpDir := t.TempDir()
	backupDir := filepath.Join(tmpDir, "backups")

	srcFile := filepath.Join(tmpDir, "staged.conf")
	if err := os.WriteFile(srcFile, []byte("data\n"), 0644); err != nil {
		t.Fatal(err)
	}

	dstLink := filepath.Join(tmpDir, "dangling")
	missingTarget := filepath.Join(tmpDir, "missing-target")
	if err := os.Symlink(missingTarget, dstLink); err != nil {
		t.Fatal(err)
	}

	if err := installFile(srcFile, dstLink, tmpDir, backupDir); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}

	got, err := os.ReadFile(dstLink)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "data\n" {
		t.Errorf("unexpected installed content: %q", string(got))
	}

	bakLink := filepath.Join(backupDir, dstLink)
	bakTarget, err := os.Readlink(bakLink)
	if err != nil {
		t.Fatalf("expected symlink backup: %v", err)
	}
	if bakTarget != missingTarget {
		t.Errorf("expected backup link target %s, got %s", missingTarget, bakTarget)
	}
	if _, err := os.Lstat(bakLink + ".content"); !os.IsNotExist(err) {
		t.Errorf("dangling symlink must not produce a .content snapshot")
	}
}

func TestInstallFileOverDirectoryDst(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	dstDir := filepath.Join(destDir, "etc", "app")
	innerFile := filepath.Join(dstDir, "inner", "keep.conf")
	if err := os.MkdirAll(filepath.Dir(innerFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(innerFile, []byte("keep=1\n"), 0644); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "staged.conf")
	if err := os.WriteFile(srcFile, []byte("data\n"), 0644); err != nil {
		t.Fatal(err)
	}

	err := installFile(srcFile, dstDir, destDir, backupDir)
	if err == nil {
		t.Fatalf("expected error when installing over a directory")
	}
	if !strings.Contains(err.Error(), "backup failed") {
		t.Errorf("expected backup failure for directory dst, got: %v", err)
	}
	gotInner, rerr := os.ReadFile(innerFile)
	if rerr != nil || string(gotInner) != "keep=1\n" {
		t.Errorf("expected existing directory tree to remain untouched, got err=%v content=%q", rerr, string(gotInner))
	}
}

func TestPrintPreviewSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "target.conf")
	if err := os.WriteFile(target, []byte("key=value\n"), 0644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmpDir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		printPreview(link, false)
	})
	if !strings.Contains(out, "[Symlink] -> "+target) {
		t.Errorf("expected symlink preview, got:\n%s", out)
	}
}

func TestRunSdiffMergeTroubleExitCode(t *testing.T) {
	fakeBin := t.TempDir()
	script := filepath.Join(fakeBin, "sdiff")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 2\n"), 0755); err != nil {
		t.Fatal(err)
	}
	oldBin := sdiffBin
	sdiffBin = script
	t.Cleanup(func() { sdiffBin = oldBin })

	var mergedTmp string
	var ok bool
	errOut := captureStderr(t, func() {
		mergedTmp, ok = runSdiffMerge("/nonexistent/old.conf", "/nonexistent/new.conf", nil)
	})
	if ok {
		t.Errorf("expected sdiff exit 2 to be treated as failure")
	}
	if !strings.Contains(errOut, "sdiff merge failed") {
		t.Errorf("expected sdiff failure message, got: %q", errOut)
	}
	if mergedTmp != "" {
		_ = os.Remove(mergedTmp)
		t.Errorf("expected no temp path on failure, got %s", mergedTmp)
	}
}

func TestDryRunCLIIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := buildTestBinary(t)

	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")

	if err := os.MkdirAll(filepath.Join(stagedDir, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, ".git", "config"), []byte("[core]\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, ".DS_Store"), []byte("junk"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, ".gitignore"), []byte("dist/\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(stagedDir, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(destDir, "etc"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "hosts"), []byte("127.0.0.1 localhost\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(destDir, "etc", "hosts"), []byte("127.0.0.1 localhost\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "rc.conf"), []byte("hostname=\"web02\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(destDir, "etc", "rc.conf"), []byte("hostname=\"web01\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	binSrcData := []byte{0x89, 'P', 'N', 'G', 0x00, 0x02}
	binDstData := []byte{0x89, 'P', 'N', 'G', 0x00, 0x01}
	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "logo.png"), binSrcData, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(destDir, "etc", "logo.png"), binDstData, 0644); err != nil {
		t.Fatal(err)
	}

	if err := os.MkdirAll(filepath.Join(stagedDir, "usr", "local", "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "usr", "local", "etc", "app.conf"), []byte("debug=false\n"), 0644); err != nil {
		t.Fatal(err)
	}

	runCmd := exec.Command(binPath, "--dry-run", stagedDir, destDir)
	outBytes, err := runCmd.CombinedOutput()
	output := string(outBytes)
	if err != nil {
		t.Fatalf("cfgmerge --dry-run exited with error: %v\nOutput:\n%s", err, output)
	}

	binSrcHash := sha256.Sum256(binSrcData)
	binDstHash := sha256.Sum256(binDstData)

	expectedMarkers := []string{
		"[DRY-RUN mode enabled",
		"[NEW FILE]",
		"app.conf",
		"[DIFF DETECTED]",
		"rc.conf",
		"[BINARY DIFF DETECTED]",
		"logo.png",
		"  size   : 6",
		"  sha256 : " + hex.EncodeToString(binDstHash[:]),
		"  sha256 : " + hex.EncodeToString(binSrcHash[:]),
		"Scanned 4 file(s), found 3 new or modified item(s)",
	}
	for _, marker := range expectedMarkers {
		if !strings.Contains(output, marker) {
			t.Errorf("expected output to contain %q, full output:\n%s", marker, output)
		}
	}

	if strings.Contains(output, "hosts") {
		t.Errorf("expected identical file 'hosts' to be skipped silently, output:\n%s", output)
	}
	if strings.Contains(output, ".git") || strings.Contains(output, ".DS_Store") {
		t.Errorf("expected metadata files (.git/.DS_Store) to be ignored, output:\n%s", output)
	}

	if _, err := os.Stat(filepath.Join(destDir, "usr", "local", "etc", "app.conf")); !os.IsNotExist(err) {
		t.Errorf("dry-run must not create new files on disk")
	}
	rcContent, err := os.ReadFile(filepath.Join(destDir, "etc", "rc.conf"))
	if err != nil || string(rcContent) != "hostname=\"web01\"\n" {
		t.Errorf("dry-run must not overwrite existing files on disk, got: %q", string(rcContent))
	}
	pngContent, err := os.ReadFile(filepath.Join(destDir, "etc", "logo.png"))
	if err != nil || !bytes.Equal(pngContent, binDstData) {
		t.Errorf("dry-run must not overwrite binary files on disk, got: %x", pngContent)
	}
}

func TestControlCharFileNameSkippedCLI(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := buildTestBinary(t)

	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	if err := os.MkdirAll(filepath.Join(stagedDir, "etc"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "good.conf"), []byte("good=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "bad\x01name.conf"), []byte("evil=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "\x1b[2Jesc.conf"), []byte("evil=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "bidi\u202e.conf"), []byte("evil=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(stagedDir, "etc", "evil\x02dir"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stagedDir, "etc", "evil\x02dir", "nested.conf"), []byte("nested\n"), 0644); err != nil {
		t.Fatal(err)
	}

	runCmd := exec.Command(binPath, "--dry-run", stagedDir, destDir)
	outBytes, err := runCmd.CombinedOutput()
	output := string(outBytes)
	if err != nil {
		t.Fatalf("cfgmerge --dry-run exited with error: %v\nOutput:\n%s", err, output)
	}

	if !strings.Contains(output, "good.conf") {
		t.Errorf("expected normal file to be processed, output:\n%s", output)
	}
	if !strings.Contains(output, "Scanned 1 file(s)") {
		t.Errorf("expected only the normal file to be scanned, output:\n%s", output)
	}
	for _, poisoned := range []string{"bad\x01name.conf", "\x1b[2Jesc.conf", "bidi\u202e.conf", "nested.conf"} {
		if strings.Contains(output, poisoned) {
			t.Errorf("entry with control or bidi character in name must be skipped, got %q in output:\n%s", poisoned, output)
		}
	}
	if !strings.Contains(output, "Skip: control or unsafe character in file name") {
		t.Errorf("expected skip warning for control/unsafe file names, output:\n%s", output)
	}
	if _, err := os.Stat(filepath.Join(destDir, "etc", "bad\x01name.conf")); !os.IsNotExist(err) {
		t.Errorf("file with control character must not be installed")
	}
}

func TestInteractiveInstallCLIIntegration(t *testing.T) {
	tmpDir := t.TempDir()
	binPath := buildTestBinary(t)

	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")

	srcFile := filepath.Join(stagedDir, "etc", "app.conf")
	if err := os.MkdirAll(filepath.Dir(srcFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(srcFile, []byte("mode=new\n"), 0644); err != nil {
		t.Fatal(err)
	}

	dstFile := filepath.Join(destDir, "etc", "app.conf")
	if err := os.MkdirAll(filepath.Dir(dstFile), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dstFile, []byte("mode=old\n"), 0600); err != nil {
		t.Fatal(err)
	}

	runCmd := exec.Command(binPath, stagedDir, destDir)
	runCmd.Stdin = strings.NewReader("s\n")
	output := func() string {
		outBytes, err := runCmd.CombinedOutput()
		if err != nil {
			t.Fatalf("cfgmerge (skip) exited with error: %v\nOutput:\n%s", err, string(outBytes))
		}
		return string(outBytes)
	}()
	for _, marker := range []string{"[DIFF DETECTED]", "Action: [i]nstall overwrite"} {
		if !strings.Contains(output, marker) {
			t.Errorf("expected output to contain %q, got:\n%s", marker, output)
		}
	}

	got, err := os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "mode=old\n" {
		t.Errorf("skip must not modify destination, got: %q", string(got))
	}
	if _, err := os.Stat(filepath.Join(destDir, "var", "backups", "cfgmerge")); !os.IsNotExist(err) {
		t.Errorf("skip must not create backups")
	}

	runCmd = exec.Command(binPath, stagedDir, destDir)
	runCmd.Stdin = strings.NewReader("i\n")
	outBytes, err := runCmd.CombinedOutput()
	output = string(outBytes)
	if err != nil {
		t.Fatalf("cfgmerge (install) exited with error: %v\nOutput:\n%s", err, output)
	}
	for _, marker := range []string{"Original backed up to", "Updated and preserved metadata"} {
		if !strings.Contains(output, marker) {
			t.Errorf("expected output to contain %q, got:\n%s", marker, output)
		}
	}

	got, err = os.ReadFile(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "mode=new\n" {
		t.Errorf("install must update destination, got: %q", string(got))
	}
	info, err := os.Lstat(dstFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("expected original permissions 0600 to be preserved, got %04o", info.Mode().Perm())
	}

	bakMatches, err := filepath.Glob(filepath.Join(destDir, "var", "backups", "cfgmerge", "*", dstFile))
	if err != nil || len(bakMatches) != 1 {
		t.Fatalf("expected exactly one backup under dest_root/var/backups/cfgmerge, got %v (err: %v)", bakMatches, err)
	}
	gotBackup, err := os.ReadFile(bakMatches[0])
	if err != nil {
		t.Fatal(err)
	}
	if string(gotBackup) != "mode=old\n" {
		t.Errorf("backup content mismatch: got %q", string(gotBackup))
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

func TestBinaryEdgeCases(t *testing.T) {
	tmpDir := t.TempDir()

	ctrlXML := filepath.Join(tmpDir, "bad_ctrl.xml")
	if err := os.WriteFile(ctrlXML, []byte("<root>\x01</root>"), 0644); err != nil {
		t.Fatal(err)
	}
	if isPlainTextFile(ctrlXML) {
		t.Errorf("expected XML with abnormal control char 0x01 to be non-plain-text")
	}

	txtFile := filepath.Join(tmpDir, "item.dat")
	binFile := filepath.Join(tmpDir, "item_bin.dat")
	if err := os.WriteFile(txtFile, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(binFile, []byte("hello\x00"), 0644); err != nil {
		t.Fatal(err)
	}

	infoBin, err := os.Lstat(binFile)
	if err != nil {
		t.Fatal(err)
	}
	if isSameContent(txtFile, binFile, infoBin) {
		t.Errorf("expected plain text vs binary file to return false")
	}

	largeTextA := filepath.Join(tmpDir, "large_a.conf")
	largeTextB := filepath.Join(tmpDir, "large_b.conf")
	largeTextData := append(bytes.Repeat([]byte("line=ok\n"), 2000), []byte("tail=1\n")...)
	if err := os.WriteFile(largeTextA, largeTextData, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(largeTextB, largeTextData, 0644); err != nil {
		t.Fatal(err)
	}

	if !isPlainTextFile(largeTextA) {
		t.Errorf("expected large plain text file (> %d bytes) to be plain text", textSampleSize)
	}
	infoLargeB, err := os.Lstat(largeTextB)
	if err != nil {
		t.Fatal(err)
	}
	if !isSameContent(largeTextA, largeTextB, infoLargeB) {
		t.Errorf("expected identical large plain text files to return true")
	}

	largeBin := filepath.Join(tmpDir, "large.bin")
	largeBinData := append([]byte("prefix\x00"), bytes.Repeat([]byte("a"), textSampleSize+100)...)
	if err := os.WriteFile(largeBin, largeBinData, 0644); err != nil {
		t.Fatal(err)
	}
	if isPlainTextFile(largeBin) {
		t.Errorf("expected large binary file with NUL byte to be non-plain-text")
	}
}

func TestIsSameContentStreamingCompare(t *testing.T) {
	tmpDir := t.TempDir()
	base := bytes.Repeat([]byte("0123456789abcdef\n"), 9000)
	if len(base) <= 2*64*1024 {
		t.Fatalf("test data must exceed two comparison chunks, got %d", len(base))
	}

	write := func(name string, data []byte) string {
		path := filepath.Join(tmpDir, name)
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
		return path
	}

	fileA := write("a.conf", base)
	fileSame := write("same.conf", base)

	secondChunk := append([]byte(nil), base...)
	secondChunk[70000] = 'X'
	fileSecond := write("second.conf", secondChunk)

	lastChunk := append([]byte(nil), base...)
	lastChunk[len(lastChunk)-1] = 'X'
	fileLast := write("last.conf", lastChunk)

	infoSame, err := os.Lstat(fileSame)
	if err != nil {
		t.Fatal(err)
	}
	if !isSameContent(fileA, fileSame, infoSame) {
		t.Errorf("expected identical large files to be equal")
	}

	infoSecond, err := os.Lstat(fileSecond)
	if err != nil {
		t.Fatal(err)
	}
	if isSameContent(fileA, fileSecond, infoSecond) {
		t.Errorf("expected a difference inside the second chunk to be detected")
	}

	infoLast, err := os.Lstat(fileLast)
	if err != nil {
		t.Fatal(err)
	}
	if isSameContent(fileA, fileLast, infoLast) {
		t.Errorf("expected a difference inside the final partial chunk to be detected")
	}
}

func TestSanitizeText(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"plain\ttext\nlines", "plain\ttext\nlines"},
		{"\x1b[2Jclear\x1b]0;title\x07", `\x1B[2Jclear\x1B]0;title\x07`},
		{"a\x00b\x0bc", `a\x00b\x0Bc`},
		{"a\u009bb", `a\x9Bb`},
		{"a\u202eb", `a\u202Eb`},
		{"utf8: \u4e2d\u6587 \u00e9", "utf8: \u4e2d\u6587 \u00e9"},
	}
	for _, c := range cases {
		if got := sanitizeText(c.in); got != c.want {
			t.Errorf("sanitizeText(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPrintPreviewSanitizesEscapeSequences(t *testing.T) {
	tmpDir := t.TempDir()
	file := filepath.Join(tmpDir, "evil.conf")
	if err := os.WriteFile(file, []byte("\u009b[2Jhidden\u009b]52;c;AAA\u009c\n"), 0644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		printPreview(file, false)
	})
	if strings.ContainsRune(out, '\u009b') {
		t.Errorf("preview output contains raw C1 control character, got: %q", out)
	}
	if !strings.Contains(out, `\x9B[2Jhidden`) {
		t.Errorf("expected escape sequence rendered as visible text, got: %q", out)
	}
}

func TestPrintPreviewShowsFullTextFile(t *testing.T) {
	tmpDir := t.TempDir()
	file := filepath.Join(tmpDir, "large.conf")

	const totalLines = 50
	var b strings.Builder
	for i := 1; i <= totalLines; i++ {
		fmt.Fprintf(&b, "line-%03d\n", i)
	}
	if err := os.WriteFile(file, []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}

	out := captureStdout(t, func() {
		printPreview(file, false)
	})
	for i := 1; i <= totalLines; i++ {
		want := fmt.Sprintf("line-%03d", i)
		if !strings.Contains(out, want) {
			t.Errorf("expected preview to contain %q, got:\n%s", want, out)
			break
		}
	}
}

func TestLineRowsAndPagerWrapping(t *testing.T) {
	colored := "\033[32m12345678\033[0m"
	if got := lineRows(colored, 8); got != 1 {
		t.Errorf("expected colored 8-char line to take 1 row at width 8, got %d", got)
	}

	if got := lineRows("123456789", 8); got != 2 {
		t.Errorf("expected 9-char line at width 8 to take 2 rows, got %d", got)
	}

	if got := lineRows("中文配置", 8); got != 1 {
		t.Errorf("expected 4 wide runes at width 8 to take 1 row, got %d", got)
	}
	if got := lineRows("中文配置项", 8); got != 2 {
		t.Errorf("expected 5 wide runes at width 8 to take 2 rows, got %d", got)
	}

	p := newLinePager(true, nil)
	out := captureStdout(t, func() {
		p.Println("header-1")
		p.Println("header-2")
		p.Flush()
	})
	if !strings.Contains(out, "header-1\nheader-2\n") {
		t.Errorf("expected non-TTY pager to print lines directly, got:\n%s", out)
	}
}

func TestReadInputLineTypeAhead(t *testing.T) {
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

	if _, err := w.Write([]byte("m\nd\n")); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()

	line, ok := readInputLine()
	if !ok || line != "m" {
		t.Errorf("first line = %q, %v; want %q, true", line, ok, "m")
	}
	line, ok = readInputLine()
	if !ok || line != "d" {
		t.Errorf("second line = %q, %v; want %q, true", line, ok, "d")
	}
	if line, ok = readInputLine(); ok {
		t.Errorf("expected EOF after input exhausted, got %q", line)
	}
}

func TestReadInputLineEOFWithoutNewline(t *testing.T) {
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

	if _, err := w.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	_ = w.Close()

	line, ok := readInputLine()
	if !ok || line != "partial" {
		t.Errorf("line = %q, %v; want %q, true", line, ok, "partial")
	}
	if line, ok = readInputLine(); ok {
		t.Errorf("expected EOF, got %q", line)
	}
}

func TestRunSdiffMergeTempStays0600(t *testing.T) {
	tmpDir := t.TempDir()
	oldFile := filepath.Join(tmpDir, "old.conf")
	if err := os.WriteFile(oldFile, []byte("key=value\n"), 0640); err != nil {
		t.Fatal(err)
	}

	fakeBin := t.TempDir()
	script := filepath.Join(fakeBin, "sdiff")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	oldBin := sdiffBin
	sdiffBin = script
	t.Cleanup(func() { sdiffBin = oldBin })

	session := &mergeSession{}
	mergedTmp, ok := runSdiffMerge(oldFile, oldFile, session)
	if !ok {
		t.Fatalf("expected merge to succeed")
	}
	t.Cleanup(session.cleanup)

	info, err := os.Stat(mergedTmp)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected merged temp file to stay 0600, got %04o", info.Mode().Perm())
	}
}

func TestShowColorDiffErrorPathSanitizesOutput(t *testing.T) {
	fakeBin := t.TempDir()
	script := filepath.Join(fakeBin, "diff")
	scriptContent := "#!/bin/sh\nprintf '\\302\\233[2Jpoisoned\\n' >&2\nexit 2\n"
	if err := os.WriteFile(script, []byte(scriptContent), 0755); err != nil {
		t.Fatal(err)
	}
	oldBin := diffBin
	diffBin = script
	t.Cleanup(func() { diffBin = oldBin })

	out := captureStdout(t, func() {
		showColorDiff("/nonexistent/old.conf", "/nonexistent/new.conf", false, nil)
	})
	if strings.ContainsRune(out, '\u009b') {
		t.Errorf("diff error output contains raw C1 control character, got: %q", out)
	}
	if !strings.Contains(out, `\x9B[2Jpoisoned`) {
		t.Errorf("expected diff error output sanitized, got: %q", out)
	}
}

func TestInstallFileSymlinkTargetSanitized(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	stagedDir := filepath.Join(tmpDir, "staged")
	if err := os.MkdirAll(stagedDir, 0755); err != nil {
		t.Fatal(err)
	}
	evilTarget := "\u009b[2Jevil-target"
	stagedLink := filepath.Join(stagedDir, "link")
	if err := os.Symlink(evilTarget, stagedLink); err != nil {
		t.Fatal(err)
	}
	dstLink := filepath.Join(destDir, "link")

	var out string
	if err := func() error {
		var installErr error
		out = captureStdout(t, func() {
			installErr = installFile(stagedLink, dstLink, destDir, filepath.Join(tmpDir, "backups"))
		})
		return installErr
	}(); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}

	if strings.ContainsRune(out, '\u009b') {
		t.Errorf("install output contains raw C1 control character, got: %q", out)
	}
	if !strings.Contains(out, `-> \x9B[2Jevil-target`) {
		t.Errorf("expected symlink target sanitized in output, got: %q", out)
	}
	got, err := os.Readlink(dstLink)
	if err != nil {
		t.Fatalf("expected installed symlink to exist: %v", err)
	}
	if got != evilTarget {
		t.Errorf("installed symlink target mismatch: got %q, want %q", got, evilTarget)
	}
}

func TestWaitForSpaceKeys(t *testing.T) {
	runCase := func(input string, wantQuit bool) {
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

		gotQuit := waitForSpace(nil)
		if gotQuit != wantQuit {
			t.Errorf("waitForSpace(%q) = %v, want %v", input, gotQuit, wantQuit)
		}
	}

	runCase("x\r\n ", false)
	runCase("a\nq", true)
	runCase("Q", true)
}

func TestLinePagerSkipStopsFurtherLines(t *testing.T) {
	p := &linePager{
		enabled: true,
		skipped: true,
	}
	out := captureStdout(t, func() {
		p.Println("should-not-print-1")
		p.Println("should-not-print-2")
		p.Flush()
	})
	if out != "" {
		t.Errorf("expected skipped pager to emit nothing, got %q", out)
	}
}
