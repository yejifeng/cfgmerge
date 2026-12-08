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

func mustLstat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", path, err)
	}
	return info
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

// installFakeDiffTools 为测试注入伪造的 diff 与 sdiff 可执行脚本，并在清理时自动还原全局变量。
func installFakeDiffTools(t *testing.T, diffBody, sdiffBody string) {
	t.Helper()
	fakeBin := t.TempDir()
	oldDiff, oldSdiff := diffBin, sdiffBin
	t.Cleanup(func() {
		diffBin = oldDiff
		sdiffBin = oldSdiff
	})
	if diffBody != "" {
		p := filepath.Join(fakeBin, "diff")
		mustWrite(t, p, []byte(diffBody), 0755)
		diffBin = p
	}
	if sdiffBody != "" {
		p := filepath.Join(fakeBin, "sdiff")
		mustWrite(t, p, []byte(sdiffBody), 0755)
		sdiffBin = p
	}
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
	if err := os.Chmod(writableTool, 0775); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", fakeDir)

	var resolved string
	errOut := captureStderr(t, func() {
		resolved = resolveToolBin("/nonexistent/faketool_writable", "faketool_writable")
	})
	if resolved != "" {
		t.Errorf("expected empty string when no trusted binary is available, got %q", resolved)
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
	if resolved != "" {
		t.Errorf("expected empty string when PATH binary is symlink, got %q", resolved)
	}
	if !strings.Contains(errOutLink, "symlink binary not allowed") {
		t.Errorf("expected symlink rejection warning on stderr, got: %q", errOutLink)
	}
}

func TestMakeBackupRootIsolatedFromDest(t *testing.T) {
	dest := "/srv/app/config"
	bak := makeBackupRoot(dest)
	if strings.HasPrefix(filepath.Clean(bak), filepath.Clean(dest)+string(filepath.Separator)) {
		t.Fatalf("backup root %q should not be nested inside destRoot %q", bak, dest)
	}
	if !strings.HasPrefix(filepath.Clean(bak), filepath.Clean(defaultBackupBase)) {
		t.Fatalf("expected backup root %q under %q", bak, defaultBackupBase)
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
	diffBin = ""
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
	sdiffBin = ""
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
	installFakeDiffTools(t, "", "#!/bin/sh\nexit 0\n")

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
	session := &termSession{allTemps: make(map[string]struct{})}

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
	dstInfo := mustLstat(t, binDst)
	srcInfo := mustLstat(t, binSrc)
	withStdin(t, "h\ns\n", func() {
		res := handleBinaryPrompt(
			binSrc,
			binDst,
			destDir,
			bakDir,
			newFileInspectMeta(binDst, dstInfo),
			newFileInspectMeta(binSrc, srcInfo),
			session,
		)
		if res != promptNextFile {
			t.Errorf("expected promptNextFile on s, got %v", res)
		}
	})

	installFakeDiffTools(
		t,
		"#!/bin/sh\necho '-old'\necho '+new'\nexit 1\n",
		"#!/bin/sh\necho 'merged=1' > \"$2\"\nexit 0\n",
	)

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

func TestMergeDeclinedCleansTempFileAndKeepsDst(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")
	mustMkdir(t, destDir)
	session := &termSession{allTemps: make(map[string]struct{})}

	installFakeDiffTools(
		t,
		"#!/bin/sh\necho '-old'\necho '+new'\nexit 1\n",
		"#!/bin/sh\necho 'candidate=1' > \"$2\"\nexit 0\n",
	)

	txtDst := filepath.Join(destDir, "service.conf")
	txtSrc := filepath.Join(tmpDir, "service.conf")
	mustWrite(t, txtDst, []byte("keep=me\n"), 0644)
	mustWrite(t, txtSrc, []byte("staged=1\n"), 0644)

	withStdin(t, "m\nn\ns\n", func() {
		if res := handleTextDiffPrompt(txtSrc, txtDst, destDir, bakDir, false, session); res != promptNextFile {
			t.Errorf("expected promptNextFile after declining merge and skipping, got %v", res)
		}
	})
	if session.pendingTmp != "" {
		t.Errorf("expected pendingTmp to be cleared after declining merge, got %q", session.pendingTmp)
	}
	if gotDst := string(mustRead(t, txtDst)); gotDst != "keep=me\n" {
		t.Errorf("destination file should remain untouched, got %q", gotDst)
	}
}

func TestMergeInstallFailureDetachesTempFileAndStripsSetuid(t *testing.T) {
	// 使用隔离的 TMPDIR 避免并发测试扫描全局 os.TempDir() 产生干扰。
	isolatedTmp := t.TempDir()
	t.Setenv("TMPDIR", isolatedTmp)

	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")
	mustMkdir(t, destDir)
	session := &termSession{allTemps: make(map[string]struct{})}

	installFakeDiffTools(
		t,
		"#!/bin/sh\necho '-old'\necho '+new'\nexit 1\n",
		"#!/bin/sh\necho 'merged_retry=1' > \"$2\"\nexit 0\n",
	)

	txtDst := filepath.Join(destDir, "fail.conf")
	txtSrc := filepath.Join(tmpDir, "fail.conf")
	mustWrite(t, txtDst, []byte("old=1\n"), 0600)
	_ = os.Chmod(txtDst, 0o600|os.ModeSetuid)
	mustWrite(t, txtSrc, []byte("new=1\n"), 0644)

	// 制造备份目录层级冲突：将 bakDir 设为普通文件，随后 ensureParentDir 尝试在其下创建子目录时会失败。
	mustWrite(t, bakDir, []byte("blocking file"), 0600)

	var keptTmp string
	captureStdout(t, func() {
		withStdin(t, "m\ny\n", func() {
			if res := handleTextDiffPrompt(txtSrc, txtDst, destDir, bakDir, false, session); res != promptNextFile {
				t.Errorf("expected promptNextFile when merge install fails, got %v", res)
			}
		})
	})
	if session.pendingTmp != "" {
		t.Errorf("expected session to detach temp file on install failure, got %q", session.pendingTmp)
	}
	matches, err := filepath.Glob(filepath.Join(isolatedTmp, "cfgmerge.merge.*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range matches {
		if data, rerr := os.ReadFile(p); rerr == nil && string(data) == "merged_retry=1\n" {
			keptTmp = p
			break
		}
	}
	if keptTmp == "" {
		t.Fatalf("expected detached merged temp file to remain on disk for retry")
	}

	// 修复备份阻塞文件后重试安装合并文件，验证 setuid 位已被剥离
	_ = os.Remove(bakDir)
	withStdin(t, "m\ny\n", func() {
		if res := handleTextDiffPrompt(txtSrc, txtDst, destDir, bakDir, false, session); res != promptNextFile {
			t.Fatalf("expected retry merge install to succeed, got %v", res)
		}
	})
	info := mustLstat(t, txtDst)
	if info.Mode()&os.ModeSetuid != 0 {
		t.Errorf("expected setuid bit stripped on merged install, got mode %v", info.Mode())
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
		src  string
		dst  string
		want bool
		desc string
	}{
		{fileA, fileB, true, "identical text files"},
		{fileA, fileC, false, "same-size text files with different content"},
		{fileA, fileD, false, "different-size text files"},
		{binSame1, binSame2, true, "identical binary files"},
		{binSame1, binDiff, false, "different binary files"},
	}

	for _, tc := range cases {
		mSrc := newFileInspectMeta(tc.src, mustLstat(t, tc.src))
		mDst := newFileInspectMeta(tc.dst, mustLstat(t, tc.dst))
		if got := isSameContentWithMeta(mSrc, mDst); got != tc.want {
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

func TestSnapshotSymlinkTargetEdgeCases(t *testing.T) {
	tmpDir := t.TempDir()

	danglingLink := filepath.Join(tmpDir, "dangling_link")
	if err := os.Symlink(filepath.Join(tmpDir, "missing_target"), danglingLink); err != nil {
		t.Fatal(err)
	}
	danglingSnap := filepath.Join(tmpDir, "dangling.snap")
	if err := snapshotSymlinkTarget(danglingLink, danglingSnap); err != nil {
		t.Errorf("expected dangling symlink snapshot to be skipped without error, got: %v", err)
	}
	if _, err := os.Lstat(danglingSnap); !os.IsNotExist(err) {
		t.Errorf("expected no snapshot file created for dangling symlink")
	}

	targetDir := filepath.Join(tmpDir, "target_dir")
	mustMkdir(t, targetDir)
	dirLink := filepath.Join(tmpDir, "dir_link")
	if err := os.Symlink(targetDir, dirLink); err != nil {
		t.Fatal(err)
	}
	dirSnap := filepath.Join(tmpDir, "dir.snap")
	if err := snapshotSymlinkTarget(dirLink, dirSnap); err != nil {
		t.Errorf("expected directory symlink snapshot to be skipped without error, got: %v", err)
	}

	validTarget := filepath.Join(tmpDir, "valid_target")
	mustWrite(t, validTarget, []byte("hello\n"), 0777)
	validLink := filepath.Join(tmpDir, "valid_link")
	if err := os.Symlink(validTarget, validLink); err != nil {
		t.Fatal(err)
	}
	validSnap := filepath.Join(tmpDir, "valid.snap")
	if err := snapshotSymlinkTarget(validLink, validSnap); err != nil {
		t.Fatalf("expected snapshot to succeed, got: %v", err)
	}
	snapInfo := mustLstat(t, validSnap)
	if snapInfo.Mode().Perm() != 0600 {
		t.Errorf("expected snapshot permissions clamped to 0600, got %04o", snapInfo.Mode().Perm())
	}

	existingSnap := filepath.Join(tmpDir, "existing.snap")
	mustWrite(t, existingSnap, []byte("already here"), 0600)
	if err := snapshotSymlinkTarget(validLink, existingSnap); err == nil {
		t.Errorf("expected error when snapshot file already exists")
	}

	oldLimit := maxSymlinkSnapBytes
	maxSymlinkSnapBytes = 4
	t.Cleanup(func() { maxSymlinkSnapBytes = oldLimit })

	oversizedSnap := filepath.Join(tmpDir, "oversized.snap")
	if err := snapshotSymlinkTarget(validLink, oversizedSnap); err == nil || !strings.Contains(err.Error(), "exceeds snapshot limit") {
		t.Errorf("expected snapshot limit error for 6-byte target with limit 4, got: %v", err)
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
	infoExisting := mustLstat(t, dstExisting)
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
	info := mustLstat(t, dstFile)
	if info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSetuid == 0 {
		t.Errorf("expected setuid + 0600 preserved, got %s", info.Mode().String())
	}

	raceSrc := filepath.Join(tmpDir, "race.conf")
	raceDst := filepath.Join(tmpDir, "race_out.conf")
	mustWrite(t, raceSrc, []byte("initial"), 0644)
	staleInfo := mustLstat(t, raceSrc)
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

func TestUnsafeNamesCollectAndSanitize(t *testing.T) {
	if !hasUnsafeFileName("bad\x1b[31m.conf") {
		t.Errorf("expected ANSI escape sequence to be flagged as unsafe")
	}
	if !hasUnsafeFileName("spoof\u202e.txt") {
		t.Errorf("expected Unicode BiDi override character to be flagged as unsafe")
	}
	if hasUnsafeFileName("valid_config-01.yaml") {
		t.Errorf("expected normal filename to be safe")
	}
	if err := validateRelPath("../etc/passwd"); err == nil {
		t.Errorf("expected traversal path to fail validation")
	}
	if err := validateRelPath("etc/nginx/nginx.conf"); err != nil {
		t.Errorf("expected normal relative path to pass validation: %v", err)
	}

	tmpDir := t.TempDir()
	mustMkdir(t, filepath.Join(tmpDir, "etc"))
	mustWrite(t, filepath.Join(tmpDir, "etc", "keep.conf"), []byte("ok=1\n"), 0644)
	mustWrite(t, filepath.Join(tmpDir, "etc", "bad\x1b[2J.conf"), []byte("bad=1\n"), 0644)

	var rels []string
	errOut := captureStderr(t, func() {
		var err error
		rels, err = collectStagedFiles(tmpDir)
		if err != nil {
			t.Fatalf("collectStagedFiles failed: %v", err)
		}
	})
	if len(rels) != 1 || rels[0] != filepath.Join("etc", "keep.conf") {
		t.Fatalf("expected only safe file collected, got %v", rels)
	}
	if !strings.Contains(errOut, "control or unsafe character") {
		t.Errorf("expected skip warning on stderr, got: %q", errOut)
	}

	sanitized := sanitizeText("a\x1b[31mb\u202ec\td\ne")
	if strings.Contains(sanitized, "\x1b") || strings.Contains(sanitized, "\u202e") {
		t.Errorf("expected dangerous characters to be escaped, got %q", sanitized)
	}
	if !strings.Contains(sanitized, "\td\ne") {
		t.Errorf("expected tab and newline to be preserved, got %q", sanitized)
	}
}

func TestLineRowsCalculation(t *testing.T) {
	if got := lineRows("", 80); got != 1 {
		t.Errorf("expected empty line to take 1 row, got %d", got)
	}
	if got := lineRows("\x1b[31mhello\x1b[0m", 80); got != 1 {
		t.Errorf("expected ANSI colored short line to take 1 row, got %d", got)
	}
	if got := lineRows("中文测试字", 6); got != 2 {
		t.Errorf("expected 5 wide runes in width 6 to take 2 rows, got %d", got)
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
