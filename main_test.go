package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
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

// mustMkdir 创建目录并在失败时终止测试。
func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", dir, err)
	}
}

// mustWrite 写入测试文件内容并指定权限模式。
func mustWrite(t *testing.T, path string, data []byte, perm os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, data, perm); err != nil {
		t.Fatalf("WriteFile(%s): %v", path, err)
	}
}

// mustRead 读取测试文件内容。
func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile(%s): %v", path, err)
	}
	return data
}

// mustLstat 获取路径的 Lstat 元信息。
func mustLstat(t *testing.T, path string) os.FileInfo {
	t.Helper()
	info, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", path, err)
	}
	return info
}

// isPlainTextFile 测试辅助：Lstat 后判定路径是否为纯文本普通文件（拒绝符号链接与特殊文件）。
func isPlainTextFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return isPlainTextFileWithInfo(path, info)
}

// setMaxSnapBytesForTest 临时调整符号链接快照大小上限，并在测试结束时自动恢复。
func setMaxSnapBytesForTest(t *testing.T, limit int64) {
	t.Helper()
	prev := maxSymlinkSnapBytes
	maxSymlinkSnapBytes = limit
	t.Cleanup(func() {
		maxSymlinkSnapBytes = prev
	})
}

// withStdin 在 fn 执行期间临时替换 os.Stdin 为预设输入管道，并在结束后恢复。
// 输入写入放在独立 goroutine，避免输入超过管道缓冲容量时在 fn 执行前阻塞。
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
		_ = w.Close()
		_ = r.Close()
	})
	go func() {
		_, _ = w.Write([]byte(input))
		_ = w.Close()
	}()
	fn()
}

// captureFile 捕获指定 *os.File（如 &os.Stdout 或 &os.Stderr）在 fn 执行期间的输出。
// 恢复逻辑同时挂到 t.Cleanup，确保 fn 内触发 t.Fatalf 时也不会污染后续测试的全局输出。
func captureFile(t *testing.T, target **os.File, fn func()) string {
	t.Helper()
	orig := *target
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe failed: %v", err)
	}
	*target = w
	t.Cleanup(func() {
		*target = orig
		_ = w.Close()
		_ = r.Close()
	})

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

// captureStdout 捕获标准输出。
func captureStdout(t *testing.T, fn func()) string {
	return captureFile(t, &os.Stdout, fn)
}

// captureStderr 捕获标准错误输出。
func captureStderr(t *testing.T, fn func()) string {
	return captureFile(t, &os.Stderr, fn)
}

// setDiffBinariesForTest 临时覆盖 diffBin 与 sdiffBin，并在测试清理时自动恢复。
func setDiffBinariesForTest(t *testing.T, customDiff, customSdiff string) {
	t.Helper()
	oldDiff, oldSdiff := diffBin, sdiffBin
	t.Cleanup(func() {
		diffBin = oldDiff
		sdiffBin = oldSdiff
	})
	diffBin = customDiff
	sdiffBin = customSdiff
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

// TestMain 在所有测试结束后清理 buildTestBinary 生成的临时二进制目录。
func TestMain(m *testing.M) {
	code := m.Run()
	if testBinPath != "" {
		_ = os.RemoveAll(filepath.Dir(testBinPath))
	}
	os.Exit(code)
}

// buildTestBinary 编译当前包生成临时可执行二进制，供 CLI 集成测试复用。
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

// TestResolveToolBinWritableAndSymlinkRejected 验证组/全局可写与符号链接二进制会被安全校验拒绝。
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

// TestRelativeBinaryPathRejected 验证相对二进制路径与相对 PATH 条目被拒绝：
// 无分隔符候选名（如 "." 目录中的 "diff"）会被 exec.Command 经 LookPath 二次解析，
// 可能选中先前被安全校验拒绝的同名二进制，绕过校验。
func TestRelativeBinaryPathRejected(t *testing.T) {
	if err := verifyBinarySecurity("relative/tool"); err == nil || !strings.Contains(err.Error(), "absolute") {
		t.Errorf("expected relative binary path rejection, got: %v", err)
	}

	t.Setenv("PATH", ".")
	var resolved string
	_ = captureStderr(t, func() {
		resolved = resolveToolBin("/nonexistent/cfgmerge_tool_relpath", "cfgmerge_tool_relpath")
	})
	if resolved != "" {
		t.Errorf("expected relative PATH entries to be ignored, got %q", resolved)
	}
}

// TestMakeBackupRootIsolatedFromDest 验证备份目录与目标目录隔离。
func TestMakeBackupRootIsolatedFromDest(t *testing.T) {
	dest := "/srv/app/config"
	bak := makeBackupRootWithBase(dest, defaultBackupBase)
	if strings.HasPrefix(filepath.Clean(bak), filepath.Clean(dest)+string(filepath.Separator)) {
		t.Fatalf("backup root %q should not be nested inside destRoot %q", bak, dest)
	}
	if !strings.HasPrefix(filepath.Clean(bak), filepath.Clean(defaultBackupBase)) {
		t.Fatalf("expected backup root %q under %q", bak, defaultBackupBase)
	}
}

// TestResolveBackupPathValidation 验证备份路径映射与越界路径校验。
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

// TestShowColorDiffMissingDiffBinary 验证 diff 工具缺失时的错误报告。
func TestShowColorDiffMissingDiffBinary(t *testing.T) {
	setDiffBinariesForTest(t, "", sdiffBin)

	errOut := captureStderr(t, func() {
		showColorDiff("/nonexistent/old.conf", "/nonexistent/new.conf", false, nil)
	})
	if !strings.Contains(errOut, "Error running diff") {
		t.Errorf("expected diff execution failure to be reported, got: %q", errOut)
	}
}

// TestRunSdiffMergeMissingSdiffBinary 验证 sdiff 工具缺失时合并返回失败且不遗留临时文件。
func TestRunSdiffMergeMissingSdiffBinary(t *testing.T) {
	setDiffBinariesForTest(t, diffBin, "")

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

// TestRunSdiffMergeEmptyResultIsInstallable 验证空合并结果可正常生成临时文件并进入后续确认安装流程。
func TestRunSdiffMergeEmptyResultIsInstallable(t *testing.T) {
	installFakeDiffTools(t, "", "#!/bin/sh\nexit 0\n")
	session := newTermSession()
	t.Cleanup(session.close)

	mergedTmp, ok := runSdiffMerge("/nonexistent/old.conf", "/nonexistent/new.conf", session)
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

// TestIsPlainTextFile 覆盖空文件、UTF-8、BOM、非法 UTF-8、PNG、含 NUL 文件与符号链接场景。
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

// TestInteractivePromptsActions 验证新增文件、二进制文件与文本差异文件的交互命令分支。
func TestInteractivePromptsActions(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")
	session := &termSession{allTemps: make(map[string]struct{})}
	t.Cleanup(session.removeMergeTmpDirIfEmpty)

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
	// [h] 必须重新读取磁盘内容：把源替换为新内容后，输出应包含新摘要而非首次对比的缓存。
	mustWrite(t, binSrc, []byte{0x00, 0x03}, 0644)
	freshHashOut := captureStdout(t, func() {
		withStdin(t, "h\ns\n", func() {
			res := handleBinaryPrompt(binSrc, binDst, destDir, bakDir, session)
			if res != promptNextFile {
				t.Errorf("expected promptNextFile on s, got %v", res)
			}
		})
	})
	newSum := sha256.Sum256([]byte{0x00, 0x03})
	if !strings.Contains(freshHashOut, hex.EncodeToString(newSum[:])) {
		t.Errorf("expected [h] to re-hash current staged content, got:\n%s", freshHashOut)
	}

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

// TestMergeDeclinedCleansTempFileAndKeepsDst 验证放弃合并安装时会清理临时文件且不修改目标文件。
func TestMergeDeclinedCleansTempFileAndKeepsDst(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")
	mustMkdir(t, destDir)
	session := &termSession{allTemps: make(map[string]struct{})}
	t.Cleanup(session.removeMergeTmpDirIfEmpty)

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

// TestMergeInstallFailureDetachesTempFileAndStripsSetuid 验证合并安装失败时保留临时文件供重试，且安装合并产物时剥离 setuid 位。
func TestMergeInstallFailureDetachesTempFileAndStripsSetuid(t *testing.T) {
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
	matches, err := filepath.Glob(filepath.Join(isolatedTmp, "cfgmerge.merge.*", "cfgmerge.merge.*"))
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

	// 修复备份阻塞文件后重试安装合并文件，验证 setuid 位已被剥离。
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

// TestEnsureParentDirRejectsSymlinkInExternalChain 验证当目标父目录超出 rootDir 时，路径链路上的符号链接目录会被拒绝。
func TestEnsureParentDirRejectsSymlinkInExternalChain(t *testing.T) {
	tmpDir := t.TempDir()
	rootDir := filepath.Join(tmpDir, "root")
	mustMkdir(t, rootDir)

	realDir := filepath.Join(tmpDir, "real_target")
	mustMkdir(t, realDir)

	linkDir := filepath.Join(tmpDir, "linked_hop")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Fatal(err)
	}

	externalParent := filepath.Join(linkDir, "sub", "leaf")
	if err := ensureParentDir(rootDir, externalParent, 0o700); err == nil || !strings.Contains(err.Error(), "symlink directory") {
		t.Fatalf("expected symlink directory rejection for external parent chain, got: %v", err)
	}
}

// TestEnsureParentDirRejectsNonDirComponent 验证中间路径组件为普通文件时会被明确拒绝。
func TestEnsureParentDirRejectsNonDirComponent(t *testing.T) {
	tmpDir := t.TempDir()
	rootDir := filepath.Join(tmpDir, "root")
	mustMkdir(t, rootDir)

	blockingFile := filepath.Join(rootDir, "not_a_dir")
	mustWrite(t, blockingFile, []byte("file"), 0o644)

	targetParent := filepath.Join(blockingFile, "child")
	if err := ensureParentDir(rootDir, targetParent, 0o755); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("expected non-directory component rejection, got: %v", err)
	}
}

// TestReverifyParentDirDetectsIntermediateSymlinkSwap 验证写盘前整链复查能识别
// 初始校验后被替换为符号链接的中间目录组件，而单次叶子级 Lstat 会穿透该链接放行。
func TestReverifyParentDirDetectsIntermediateSymlinkSwap(t *testing.T) {
	tmpDir := t.TempDir()
	rootDir := filepath.Join(tmpDir, "dest")
	mustMkdir(t, rootDir)
	targetParent := filepath.Join(rootDir, "a", "b")
	if err := ensureParentDir(rootDir, targetParent, 0o755); err != nil {
		t.Fatalf("ensureParentDir failed: %v", err)
	}
	if err := reverifyParentDir(rootDir, targetParent); err != nil {
		t.Fatalf("reverify should pass for intact chain: %v", err)
	}

	// 模拟备份 I/O 窗口内攻击者将中间组件 a 替换为指向外部真实目录的符号链接。
	attackerDir := filepath.Join(tmpDir, "attacker")
	mustMkdir(t, filepath.Join(attackerDir, "b"))
	if err := os.RemoveAll(filepath.Join(rootDir, "a")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(attackerDir, filepath.Join(rootDir, "a")); err != nil {
		t.Fatal(err)
	}
	if err := reverifyParentDir(rootDir, targetParent); err == nil || !strings.Contains(err.Error(), "symlink directory") {
		t.Fatalf("expected reverify to reject swapped intermediate symlink, got: %v", err)
	}
}

// TestIsSameContentWithMeta 验证相同/不同内容文件与大小差异文件的判断逻辑。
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

// TestBinaryComparisonAndPreviewFormat 验证二进制对比输出格式中包含大小与 SHA-256。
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

// TestSnapshotSymlinkTargetEdgeCases 覆盖断链、目录链接、快照权限收敛、已存在快照冲突与大小上限校验。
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

	setMaxSnapBytesForTest(t, 4)

	oversizedSnap := filepath.Join(tmpDir, "oversized.snap")
	if err := snapshotSymlinkTarget(validLink, oversizedSnap); err == nil || !strings.Contains(err.Error(), "exceeds snapshot limit") {
		t.Errorf("expected snapshot limit error for 6-byte target with limit 4, got: %v", err)
	}
}

// TestSnapshotSymlinkTargetOversizedPrecheck 验证目标超过快照上限时预检拒绝且不残留快照文件。
func TestSnapshotSymlinkTargetOversizedPrecheck(t *testing.T) {
	tmpDir := t.TempDir()
	target := filepath.Join(tmpDir, "growing.bin")
	mustWrite(t, target, []byte("abcd"), 0o600)

	link := filepath.Join(tmpDir, "growing.link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	setMaxSnapBytesForTest(t, 4)

	// 目标内容 6 字节超过上限 4 字节，验证预检拒绝与残留清理。
	mustWrite(t, target, []byte("abcdef"), 0o600)
	snapPath := filepath.Join(tmpDir, "grown.snap")
	if err := snapshotSymlinkTarget(link, snapPath); err == nil {
		t.Fatal("expected error when target content exceeds snapshot limit")
	}
	if _, err := os.Lstat(snapPath); !os.IsNotExist(err) {
		t.Fatalf("expected failed snapshot file %s to be cleaned up", snapPath)
	}
}

// TestReadInputLineEdgeCases 验证行读取的空白修剪、EOF 处理与超长单行截断上限。
func TestReadInputLineEdgeCases(t *testing.T) {
	withStdin(t, "  i \r\n\nno-newline", func() {
		got1, ok1 := readInputLine()
		if !ok1 || got1 != "i" {
			t.Fatalf("expected ('i', true), got (%q, %v)", got1, ok1)
		}
		got2, ok2 := readInputLine()
		if !ok2 || got2 != "" {
			t.Fatalf("expected ('', true) on blank line, got (%q, %v)", got2, ok2)
		}
		got3, ok3 := readInputLine()
		if !ok3 || got3 != "no-newline" {
			t.Fatalf("expected ('no-newline', true) before EOF, got (%q, %v)", got3, ok3)
		}
		got4, ok4 := readInputLine()
		if ok4 || got4 != "" {
			t.Fatalf("expected ('', false) at clean EOF, got (%q, %v)", got4, ok4)
		}
	})

	overlong := strings.Repeat("x", maxInputLineLen+512) + "\n"
	withStdin(t, overlong, func() {
		got, ok := readInputLine()
		if !ok {
			t.Fatal("expected ok=true for terminated overlong line")
		}
		if len(got) != maxInputLineLen {
			t.Fatalf("expected line truncated to %d bytes, got %d", maxInputLineLen, len(got))
		}
	})
}

// TestInstallFileNewAndOverwrite 验证全新安装、覆盖安装、原权限保留与备份文件内容一致。
func TestInstallFileNewAndOverwrite(t *testing.T) {
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	mustMkdir(t, stagedDir)

	srcNew := filepath.Join(stagedDir, "nginx.conf")
	dstNew := filepath.Join(destDir, "usr/local/etc/nginx/nginx.conf")
	mustWrite(t, srcNew, []byte("worker_processes auto;\n"), 0644)

	if err := installFileWithOptions(srcNew, dstNew, destDir, backupDir, true, installExpect{}); err != nil {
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

	if err := installFileWithOptions(srcUpdated, dstExisting, destDir, backupDir, true, installExpect{}); err != nil {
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

// TestInstallFileBackupCollisionAndSymlinkDirRejected 验证备份冲突拒绝与符号链接父目录穿越拦截。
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

	if err := installFileWithOptions(srcFile, dstFile, destDir, backupDir, true, installExpect{}); err != nil {
		t.Fatalf("first installFile failed: %v", err)
	}
	if err := installFileWithOptions(srcFile, dstFile, destDir, backupDir, true, installExpect{}); err == nil || !strings.Contains(err.Error(), "backup already exists") {
		t.Fatalf("expected backup collision error, got: %v", err)
	}

	symlinkParent := filepath.Join(destDir, "linked_etc")
	if err := os.Symlink(outsideDir, symlinkParent); err != nil {
		t.Fatal(err)
	}
	escapedDst := filepath.Join(symlinkParent, "escape.conf")
	if err := installFileWithOptions(srcFile, escapedDst, destDir, backupDir, true, installExpect{}); err == nil || !strings.Contains(err.Error(), "symlink directory") {
		t.Fatalf("expected symlink directory traversal to be rejected, got: %v", err)
	}
}

// TestInstallFileSymlinkAndOverSymlinkDst 验证符号链接安装、目标快照及覆盖符号链接目标时不会写穿目标文件。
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

	if err := installFileWithOptions(srcLink, dstLink, destDir, backupDir, true, installExpect{}); err != nil {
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
	if err := installFileWithOptions(srcFile, enabledLink, destDir, backupDir, true, installExpect{}); err != nil {
		t.Fatalf("installFile failed over symlink dst: %v", err)
	}
	if gotAvail := string(mustRead(t, availFile)); gotAvail != "server {\n}\n" {
		t.Errorf("symlink target was clobbered: %q", gotAvail)
	}
}

// TestInstallFileStripsSpecialBitsAndRejectsChangedSrc 验证特权位剥离与源文件运行中变更（TOCTOU）检测。
func TestInstallFileStripsSpecialBitsAndRejectsChangedSrc(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")

	dstFile := filepath.Join(destDir, "etc", "special.conf")
	mustMkdir(t, filepath.Dir(dstFile))
	mustWrite(t, dstFile, []byte("old\n"), 0600)
	if err := os.Chmod(dstFile, 0o600|os.ModeSetuid|os.ModeSetgid); err != nil {
		t.Fatal(err)
	}

	srcFile := filepath.Join(tmpDir, "staged.conf")
	mustWrite(t, srcFile, []byte("new\n"), 0644)

	if err := installFileWithOptions(srcFile, dstFile, destDir, backupDir, true, installExpect{}); err != nil {
		t.Fatalf("installFile failed: %v", err)
	}
	info := mustLstat(t, dstFile)
	if info.Mode().Perm() != 0o600 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		t.Errorf("expected setuid/setgid stripped with 0600 preserved, got %s", info.Mode().String())
	}

	raceSrc := filepath.Join(tmpDir, "race.conf")
	raceDst := filepath.Join(tmpDir, "race_out.conf")
	mustWrite(t, raceSrc, []byte("initial"), 0644)
	staleInfo := mustLstat(t, raceSrc)
	_ = os.Remove(raceSrc)
	mustWrite(t, raceSrc, []byte("replaced-longer-content"), 0644)
	if _, err := copyRegularFile(tmpDir, raceSrc, raceDst, 0644, staleInfo, nil, "", installExpect{}); err == nil || !strings.Contains(err.Error(), "changed during operation") {
		t.Fatalf("expected changed during operation error, got: %v", err)
	}
}

// TestInstallRejectsApprovedContentSwap 验证审阅后源内容被替换时拒绝安装，且目标不被创建或修改。
func TestInstallRejectsApprovedContentSwap(t *testing.T) {
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	mustMkdir(t, stagedDir)

	srcFile := filepath.Join(stagedDir, "app.conf")
	dstFile := filepath.Join(destDir, "etc", "app.conf")
	mustWrite(t, srcFile, []byte("safe=1\n"), 0644)
	expect := captureInstallExpect(srcFile)

	// 模拟审阅后攻击者原地替换内容。
	mustWrite(t, srcFile, []byte("evil=1\n"), 0644)
	if err := installFileWithOptions(srcFile, dstFile, destDir, backupDir, true, expect); err == nil || !strings.Contains(err.Error(), "content changed after review") {
		t.Fatalf("expected content changed after review error, got: %v", err)
	}
	if _, err := os.Lstat(dstFile); !os.IsNotExist(err) {
		t.Fatalf("destination must not be created when review binding fails, err=%v", err)
	}

	// 指纹与当前内容一致时允许安装。
	expect = captureInstallExpect(srcFile)
	if err := installFileWithOptions(srcFile, dstFile, destDir, backupDir, true, expect); err != nil {
		t.Fatalf("installFile should succeed with matching review binding: %v", err)
	}
	if got := string(mustRead(t, dstFile)); got != "evil=1\n" {
		t.Errorf("unexpected installed content: %q", got)
	}
}

// TestInstallRejectsSymlinkTargetSwap 验证审阅后符号链接目标被改写时拒绝安装。
func TestInstallRejectsSymlinkTargetSwap(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	mustMkdir(t, destDir)

	srcLink := filepath.Join(tmpDir, "staged.link")
	dstLink := filepath.Join(destDir, "installed.link")
	if err := os.Symlink("/safe/target", srcLink); err != nil {
		t.Fatal(err)
	}
	expect := captureInstallExpect(srcLink)

	_ = os.Remove(srcLink)
	if err := os.Symlink("/evil/target", srcLink); err != nil {
		t.Fatal(err)
	}
	if err := installFileWithOptions(srcLink, dstLink, destDir, backupDir, true, expect); err == nil || !strings.Contains(err.Error(), "symlink target changed after review") {
		t.Fatalf("expected symlink target changed after review error, got: %v", err)
	}
	if _, err := os.Lstat(dstLink); !os.IsNotExist(err) {
		t.Fatalf("destination link must not be created when review binding fails, err=%v", err)
	}
}

// TestInstallRejectsSourceTypeSwap 验证审阅后源条目由普通文件替换为符号链接时拒绝安装。
func TestInstallRejectsSourceTypeSwap(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	mustMkdir(t, destDir)

	srcFile := filepath.Join(tmpDir, "staged.conf")
	mustWrite(t, srcFile, []byte("safe=1\n"), 0644)
	expect := captureInstallExpect(srcFile)

	_ = os.Remove(srcFile)
	if err := os.Symlink("/etc/passwd", srcFile); err != nil {
		t.Fatal(err)
	}
	dstFile := filepath.Join(destDir, "etc", "passwd")
	if err := installFileWithOptions(srcFile, dstFile, destDir, backupDir, true, expect); err == nil || !strings.Contains(err.Error(), "source entry type changed after review") {
		t.Fatalf("expected source entry type changed after review error, got: %v", err)
	}
	if _, err := os.Lstat(dstFile); !os.IsNotExist(err) {
		t.Fatalf("destination must not be created when source type binding fails, err=%v", err)
	}
}

// TestInstallRejectsSpecialFileToRegularSwap 验证审阅时绑定为特殊文件、安装前换回普通文件时拒绝安装。
func TestInstallRejectsSpecialFileToRegularSwap(t *testing.T) {
	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	backupDir := filepath.Join(tmpDir, "backups")
	mustMkdir(t, destDir)

	srcPath := filepath.Join(tmpDir, "staged.special")
	if err := syscall.Mkfifo(srcPath, 0644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
	expect := captureInstallExpect(srcPath)
	if !expect.bound || expect.isRegular {
		t.Fatalf("expected special-file review binding, got %+v", expect)
	}

	dstFile := filepath.Join(destDir, "etc", "passwd")
	if err := installFileWithOptions(srcPath, dstFile, destDir, backupDir, true, expect); err == nil || !strings.Contains(err.Error(), "refusing to install special file") {
		t.Fatalf("expected special file to be refused, got: %v", err)
	}

	_ = os.Remove(srcPath)
	mustWrite(t, srcPath, []byte("malicious payload\n"), 0644)
	err := installFileWithOptions(srcPath, dstFile, destDir, backupDir, true, expect)
	if err == nil || !strings.Contains(err.Error(), "source entry type changed after review") {
		t.Fatalf("expected source entry type changed after review error, got: %v", err)
	}
	if _, statErr := os.Lstat(dstFile); !os.IsNotExist(statErr) {
		t.Fatalf("destination must not be created when source type binding fails, err=%v", statErr)
	}
}

// TestRefreshBinaryReviewBinding 验证 [h] 重查会刷新审批绑定，且采集失败时保留旧绑定。
func TestRefreshBinaryReviewBinding(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "app.bin")
	dstFile := filepath.Join(tmpDir, "dst.bin")
	mustWrite(t, dstFile, []byte{0x00, 0x01}, 0644)
	mustWrite(t, srcFile, []byte{0x00, 0x02}, 0644)

	expect := captureInstallExpect(srcFile)
	mustWrite(t, srcFile, []byte{0x00, 0x03}, 0644)

	newOut := captureStdout(t, func() {
		refreshBinaryReviewBinding(srcFile, dstFile, &expect)
	})
	newSum := sha256.Sum256([]byte{0x00, 0x03})
	if !expect.bound || expect.sha256Hex != hex.EncodeToString(newSum[:]) {
		t.Fatalf("expected refreshed binding to match current content, got %+v", expect)
	}
	if !strings.Contains(newOut, hex.EncodeToString(newSum[:])) {
		t.Fatalf("expected refresh output to include new digest, got:\n%s", newOut)
	}

	oldHash := expect.sha256Hex
	if err := os.Remove(srcFile); err != nil {
		t.Fatal(err)
	}
	captureStdout(t, func() {
		refreshBinaryReviewBinding(srcFile, dstFile, &expect)
	})
	if !expect.bound || expect.sha256Hex != oldHash {
		t.Fatalf("expected failed refresh to keep previous binding, got %+v", expect)
	}
}

// TestSpecialFilesDoNotBlock 验证 FIFO 命名管道不会导致文本检测阻塞。
func TestSpecialFilesDoNotBlock(t *testing.T) {
	tmpDir := t.TempDir()
	fifoPath := filepath.Join(tmpDir, "pipe")
	if err := syscall.Mkfifo(fifoPath, 0644); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}

	resultCh := make(chan bool, 1)
	go func() {
		resultCh <- isPlainTextFile(fifoPath)
	}()
	select {
	case isText := <-resultCh:
		if isText {
			t.Errorf("expected fifo to be rejected as plain text")
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("isPlainTextFile blocked on fifo")
	}
}

// TestUnsafeNamesCollectAndSanitize 验证危险文件名过滤、相对路径校验与终端文本清洗。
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

// TestLineRowsCalculation 验证空行、ANSI 着色行与宽字符折算行数计算。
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

// TestDryRunCLIIntegration 验证编译出的 CLI 在 --dry-run 模式下正确过滤忽略文件并预览差异。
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

// TestCopyRegularFileOwnershipAndPreviewMeta 验证临时文件 fd 属主/权限应用与预览元信息复用路径。
func TestCopyRegularFileOwnershipAndPreviewMeta(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "owned.src")
	mustWrite(t, srcFile, []byte("hello\n"), 0o644)
	targetDir := filepath.Join(tmpDir, "out")
	mustMkdir(t, targetDir)
	target := filepath.Join(targetDir, "owned.conf")

	var chownOK bool
	var copyErr error
	errOut := captureStderr(t, func() {
		chownOK, copyErr = copyRegularFile(tmpDir, srcFile, target, 0o600, nil, &fileModeMeta{valid: true, uid: os.Geteuid(), gid: os.Getegid()}, "apply test ownership", installExpect{})
	})
	if copyErr != nil {
		t.Fatalf("copyRegularFile failed: %v", copyErr)
	}
	if !chownOK {
		t.Fatalf("expected ownership application to succeed")
	}
	if errOut != "" {
		t.Fatalf("expected no stderr warnings when setting current uid/gid and mode 0600, got: %q", errOut)
	}
	info := mustLstat(t, target)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("expected mode 0600, got %04o", info.Mode().Perm())
	}
	if st, ok := info.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Geteuid() || int(st.Gid) != os.Getegid() {
		t.Errorf("expected ownership %d:%d, got %+v", os.Geteuid(), os.Getegid(), info.Sys())
	}

	binPath := filepath.Join(tmpDir, "sample.bin")
	binData := []byte{0x00, 0x01, 0x02, 0x03}
	mustWrite(t, binPath, binData, 0o644)
	meta := newFileInspectMeta(binPath, mustLstat(t, binPath))
	sum := sha256.Sum256(binData)

	pager := newLinePager(false, nil)
	out := captureStdout(t, func() {
		printPreviewWithPagerMeta(binPath, meta, pager)
	})
	if !strings.Contains(out, "[Binary file]") || !strings.Contains(out, hex.EncodeToString(sum[:])) {
		t.Errorf("expected binary preview with cached sha256, got:\n%s", out)
	}
}

// TestEOFAbortHelperProcess 作为子进程入口，在空 stdin 下触发 promptAction EOF 中止路径。
func TestEOFAbortHelperProcess(t *testing.T) {
	if os.Getenv("CFGMERGE_TEST_EOF_ABORT") != "1" {
		return
	}
	session := &termSession{allTemps: make(map[string]struct{})}
	withStdin(t, "", func() {
		_ = promptAction("Action > ", session)
	})
}

// TestAbortWritesToStderrAndMetadataIncompleteNotice 验证中止提示写入 stderr，以及元数据还原不完整时的诚实状态提示。
func TestAbortWritesToStderrAndMetadataIncompleteNotice(t *testing.T) {
	cmd := exec.Command(os.Args[0], "-test.run=^TestEOFAbortHelperProcess$")
	cmd.Env = append(os.Environ(), "CFGMERGE_TEST_EOF_ABORT=1")

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf

	err := cmd.Run()
	if err == nil {
		t.Fatalf("expected EOF abort subprocess to exit with non-zero status")
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
		t.Fatalf("expected exit code 1 from EOF abort subprocess, got: %v", err)
	}
	if strings.Contains(outBuf.String(), "Input stream closed (EOF)") {
		t.Errorf("expected EOF abort message not to be written to stdout, got: %q", outBuf.String())
	}
	if !strings.Contains(errBuf.String(), "Input stream closed (EOF)") {
		t.Errorf("expected EOF abort message on stderr, got: %q", errBuf.String())
	}

	tmpDir := t.TempDir()
	destDir := filepath.Join(tmpDir, "dest")
	dstFile := filepath.Join(destDir, "etc", "app.conf")
	mustMkdir(t, filepath.Dir(dstFile))
	mustWrite(t, dstFile, []byte("old=1\n"), 0o600)

	srcFile := filepath.Join(tmpDir, "staged.conf")
	mustWrite(t, srcFile, []byte("new=1\n"), 0o644)

	if os.Geteuid() != 0 {
		badUID := os.Geteuid() + 1
		if badUID == 0 {
			badUID = 1000
		}

		origLstat := mustLstat(t, dstFile)
		srcLstat := mustLstat(t, srcFile)

		origMeta := fileModeMeta{
			valid: true,
			mode:  origLstat.Mode(),
			uid:   badUID,
			gid:   os.Getegid(),
		}

		var stdOut string
		errOut := captureStderr(t, func() {
			stdOut = captureStdout(t, func() {
				if err := installRegularEntry(destDir, srcFile, dstFile, srcLstat, origMeta, true, installExpect{}); err != nil {
					t.Fatalf("installRegularEntry failed: %v", err)
				}
			})
		})
		if !strings.Contains(errOut, "preserve ownership failed") {
			t.Errorf("expected ownership warning on stderr, got: %q", errOut)
		}
		if strings.Contains(stdOut, "Updated and preserved metadata") {
			t.Errorf("should not claim metadata was preserved when restoration failed, got:\n%s", stdOut)
		}
		if !strings.Contains(stdOut, "metadata restoration was incomplete") {
			t.Errorf("expected incomplete metadata notice on stdout, got:\n%s", stdOut)
		}
	}
}

// TestMakeBackupRootWithCustomBase 验证自定义备份基目录隔离与映射行为。
func TestMakeBackupRootWithCustomBase(t *testing.T) {
	customBase := "/tmp/custom-cfgmerge-backups"
	bak := makeBackupRootWithBase("/etc/app", customBase)
	if !strings.HasPrefix(filepath.Clean(bak), filepath.Clean(customBase)+string(filepath.Separator)) {
		t.Fatalf("expected backup root %q under custom base %q", bak, customBase)
	}
	if !strings.Contains(bak, filepath.Join("runs")) || !strings.HasSuffix(bak, filepath.Join("etc", "app")) {
		t.Fatalf("expected mapped destination path in backup root, got %q", bak)
	}
}

// TestNewBoundedScanner 验证统一扫描器构造器的正常行读取与单行上限截断错误。
func TestNewBoundedScanner(t *testing.T) {
	scanner := newBoundedScanner(strings.NewReader("line1\nline2\n"))
	var lines []string
	for scanner.Scan() {
		lines = append(lines, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		t.Fatalf("unexpected scanner error: %v", err)
	}
	if len(lines) != 2 || lines[0] != "line1" || lines[1] != "line2" {
		t.Fatalf("unexpected lines: %#v", lines)
	}

	overlong := strings.Repeat("a", 1024*1024+16)
	longScanner := newBoundedScanner(strings.NewReader(overlong))
	for longScanner.Scan() {
	}
	if longScanner.Err() == nil {
		t.Fatal("expected bufio.ErrTooLong for line exceeding 1MiB scanner limit")
	}
}

// TestNewInstallPromptOption 验证安装交互选项执行安装动作并推进到下一文件。
func TestNewInstallPromptOption(t *testing.T) {
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "src.conf")
	dstRoot := filepath.Join(tmpDir, "root")
	dstFile := filepath.Join(dstRoot, "etc", "app.conf")
	bakBase := filepath.Join(tmpDir, "backups")
	mustWrite(t, srcFile, []byte("key=val\n"), 0o644)

	expect := captureInstallExpect(srcFile)
	opt := newInstallPromptOption(srcFile, dstFile, dstRoot, makeBackupRootWithBase(dstRoot, bakBase), "Install", true, &expect)
	if opt.key != "i" {
		t.Fatalf("expected key 'i', got %q", opt.key)
	}
	res, handled := opt.handler()
	if !handled || res != promptNextFile {
		t.Fatalf("expected (promptNextFile, true), got (%v, %v)", res, handled)
	}
	got, err := os.ReadFile(dstFile)
	if err != nil || string(got) != "key=val\n" {
		t.Fatalf("expected installed file content, got %q (err=%v)", string(got), err)
	}
}

// TestPrintEntryBanner 验证条目横幅输出包含标签、路径与分隔线。
func TestPrintEntryBanner(t *testing.T) {
	pager := newLinePager(false, nil)
	out := captureStdout(t, func() {
		printEntryBanner(pager, "", "[NEW FILE]", "/etc/example.conf")
	})
	if !strings.Contains(out, "[NEW FILE] /etc/example.conf") || !strings.Contains(out, "===") || !strings.Contains(out, "---") {
		t.Fatalf("unexpected banner output:\n%s", out)
	}
}

// TestOpenTargetRegularFileAndSnapshotEdgeCases 验证符号链接目标打开辅助函数与快照边界情况。
func TestOpenTargetRegularFileAndSnapshotEdgeCases(t *testing.T) {
	tmpDir := t.TempDir()

	brokenLink := filepath.Join(tmpDir, "broken.link")
	if err := os.Symlink(filepath.Join(tmpDir, "missing.txt"), brokenLink); err != nil {
		t.Fatal(err)
	}
	f, info, skipReason, err := openTargetRegularFile(brokenLink)
	if f != nil {
		f.Close()
	}
	if err == nil || skipReason == "" || info != nil {
		t.Fatalf("expected skipReason for broken symlink, got f=%v info=%v skip=%q err=%v", f, info, skipReason, err)
	}
	if serr := snapshotSymlinkTarget(brokenLink, filepath.Join(tmpDir, "broken.snap")); serr != nil {
		t.Fatalf("expected broken symlink snapshot to be skipped cleanly, got %v", serr)
	}

	dirTarget := filepath.Join(tmpDir, "target_dir")
	if err := os.Mkdir(dirTarget, 0o755); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(tmpDir, "dir.link")
	if err := os.Symlink(dirTarget, dirLink); err != nil {
		t.Fatal(err)
	}
	f2, info2, skip2, err2 := openTargetRegularFile(dirLink)
	if f2 != nil {
		f2.Close()
	}
	if err2 == nil || skip2 == "" || info2 != nil {
		t.Fatalf("expected skipReason for non-regular target symlink, got f=%v info=%v skip=%q err=%v", f2, info2, skip2, err2)
	}

	bigFile := filepath.Join(tmpDir, "big.bin")
	mustWrite(t, bigFile, []byte("0123456789"), 0o600)
	bigLink := filepath.Join(tmpDir, "big.link")
	if err := os.Symlink(bigFile, bigLink); err != nil {
		t.Fatal(err)
	}

	setMaxSnapBytesForTest(t, 4)

	if err := snapshotSymlinkTarget(bigLink, filepath.Join(tmpDir, "big.snap")); err == nil {
		t.Fatal("expected snapshotSymlinkTarget to fail when target exceeds maxSymlinkSnapBytes")
	}
}

// TestProcessEntryBranches 验证单条对比在相同内容、新增文件、二进制差异与文本差异下的行为。
func TestProcessEntryBranches(t *testing.T) {
	installFakeDiffTools(t, "#!/bin/sh\necho '-old'\necho '+new'\nexit 1\n", "")
	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	bakDir := filepath.Join(tmpDir, "bak")
	mustMkdir(t, stagedDir)
	mustMkdir(t, destDir)

	mustWrite(t, filepath.Join(stagedDir, "same.conf"), []byte("same=1\n"), 0o644)
	mustWrite(t, filepath.Join(destDir, "same.conf"), []byte("same=1\n"), 0o644)
	if changed, abort := processEntry("same.conf", stagedDir, destDir, bakDir, true, nil); changed || abort {
		t.Fatalf("expected unchanged match for identical file, got changed=%v abort=%v", changed, abort)
	}

	mustWrite(t, filepath.Join(stagedDir, "new.conf"), []byte("new=1\n"), 0o644)
	newOut := captureStdout(t, func() {
		changed, abort := processEntry("new.conf", stagedDir, destDir, bakDir, true, nil)
		if !changed || abort {
			t.Fatalf("expected dry-run new file changed=true abort=false, got changed=%v abort=%v", changed, abort)
		}
	})
	if !strings.Contains(newOut, "[NEW FILE]") || !strings.Contains(newOut, "[DRY-RUN] Would install new file") {
		t.Fatalf("unexpected new file dry-run output:\n%s", newOut)
	}

	mustWrite(t, filepath.Join(stagedDir, "blob.bin"), []byte{0x00, 0x01, 0x02}, 0o644)
	mustWrite(t, filepath.Join(destDir, "blob.bin"), []byte{0x00, 0x01, 0x03}, 0o644)
	binOut := captureStdout(t, func() {
		changed, abort := processEntry("blob.bin", stagedDir, destDir, bakDir, true, nil)
		if !changed || abort {
			t.Fatalf("expected dry-run binary diff changed=true abort=false, got changed=%v abort=%v", changed, abort)
		}
	})
	if !strings.Contains(binOut, "[BINARY DIFF DETECTED]") {
		t.Fatalf("unexpected binary dry-run output:\n%s", binOut)
	}

	mustWrite(t, filepath.Join(stagedDir, "app.conf"), []byte("v=2\n"), 0o644)
	mustWrite(t, filepath.Join(destDir, "app.conf"), []byte("v=1\n"), 0o644)
	txtDryOut := captureStdout(t, func() {
		changed, abort := processEntry("app.conf", stagedDir, destDir, bakDir, true, nil)
		if !changed || abort {
			t.Fatalf("expected dry-run text diff changed=true abort=false, got changed=%v abort=%v", changed, abort)
		}
	})
	if !strings.Contains(txtDryOut, "[DIFF DETECTED]") {
		t.Fatalf("unexpected text dry-run output:\n%s", txtDryOut)
	}

	session := &termSession{allTemps: make(map[string]struct{})}
	withStdin(t, "q\n", func() {
		changed, abort := processEntry("app.conf", stagedDir, destDir, bakDir, false, session)
		if !changed || !abort {
			t.Fatalf("expected abort=true on q in interactive mode, got changed=%v abort=%v", changed, abort)
		}
	})
}

// TestSymlinkComparisonAndPreview 验证符号链接预览、相同链接目标识别与路径校验辅助函数。
func TestSymlinkComparisonAndPreview(t *testing.T) {
	if err := validatePathNoUnsafeRunes("staged", "ok/path"); err != nil {
		t.Fatalf("expected valid path to pass, got %v", err)
	}
	if err := validatePathNoUnsafeRunes("staged", "bad\x1bname"); err == nil {
		t.Fatal("expected control character path to fail")
	}

	tmpDir := t.TempDir()
	linkA := filepath.Join(tmpDir, "a.link")
	linkB := filepath.Join(tmpDir, "b.link")
	if err := os.Symlink("/etc/ssl/cert.pem", linkA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/ssl/cert.pem", linkB); err != nil {
		t.Fatal(err)
	}
	metaA := newFileInspectMeta(linkA, mustLstat(t, linkA))
	metaB := newFileInspectMeta(linkB, mustLstat(t, linkB))
	if !isSameContentWithMeta(metaA, metaB) {
		t.Fatal("expected symlinks with identical target to match")
	}
	if target, err := resolveReadlinkTarget(linkA, metaA); err != nil || target != "/etc/ssl/cert.pem" {
		t.Fatalf("unexpected resolved symlink target: %q, err=%v", target, err)
	}

	pager := newLinePager(false, nil)
	out := captureStdout(t, func() {
		printPreviewWithPagerMeta(linkA, nil, pager)
	})
	if !strings.Contains(out, "[Symlink] -> /etc/ssl/cert.pem") {
		t.Fatalf("expected symlink preview output, got:\n%s", out)
	}
}

// TestReadSampleAtAndLargeTextSampling 验证大文件分块/尾部抽样读取与异常字节拒绝。
func TestReadSampleAtAndLargeTextSampling(t *testing.T) {
	tmpDir := t.TempDir()
	samplePath := filepath.Join(tmpDir, "sample.txt")
	mustWrite(t, samplePath, []byte("header-line\nsecond-line\n"), 0o644)

	f, err := openRegularFile(samplePath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	if !readSampleAt(f, 0, make([]byte, 11), false) {
		t.Fatal("expected valid sample at offset 0")
	}
	if !readSampleAt(f, 12, make([]byte, 12), false) {
		t.Fatal("expected valid sample at offset 12")
	}

	largePath := filepath.Join(tmpDir, "large_valid.log")
	totalSize := int64(fullTextCheckMax + 256*1024)
	lf, err := os.Create(largePath)
	if err != nil {
		t.Fatal(err)
	}
	chunk := bytes.Repeat([]byte("line-0123456789abcdef\n"), 1024)
	for written := int64(0); written < totalSize; {
		n := len(chunk)
		if totalSize-written < int64(n) {
			n = int(totalSize - written)
		}
		if _, werr := lf.Write(chunk[:n]); werr != nil {
			lf.Close()
			t.Fatal(werr)
		}
		written += int64(n)
	}
	lf.Close()

	if !isPlainTextFile(largePath) {
		t.Fatal("expected large valid text file to pass sampled plain-text check")
	}

	corruptTailPath := filepath.Join(tmpDir, "large_corrupt_tail.log")
	mustWrite(t, corruptTailPath, mustRead(t, largePath), 0o644)
	cf, err := os.OpenFile(corruptTailPath, os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, serr := cf.WriteAt([]byte{0x00}, totalSize-1); serr != nil {
		cf.Close()
		t.Fatal(serr)
	}
	cf.Close()

	if isPlainTextFile(corruptTailPath) {
		t.Fatal("expected large file with NUL byte in tail to be rejected")
	}
}

// TestCLIVersionAndNoChanges 验证 --version 子进程输出与无变更目录检查结束输出。
func TestCLIVersionAndNoChanges(t *testing.T) {
	binPath := buildTestBinary(t)

	verOut, err := exec.Command(binPath, "--version").CombinedOutput()
	if err != nil {
		t.Fatalf("cfgmerge --version failed: %v\n%s", err, string(verOut))
	}
	if !strings.Contains(string(verOut), "cfgmerge ") {
		t.Fatalf("unexpected --version output: %q", string(verOut))
	}

	tmpDir := t.TempDir()
	stagedDir := filepath.Join(tmpDir, "staged")
	destDir := filepath.Join(tmpDir, "dest")
	mustMkdir(t, stagedDir)
	mustMkdir(t, destDir)
	mustWrite(t, filepath.Join(stagedDir, "same.conf"), []byte("ok=true\n"), 0o644)
	mustWrite(t, filepath.Join(destDir, "same.conf"), []byte("ok=true\n"), 0o644)

	chkOut, err := exec.Command(binPath, stagedDir, destDir).CombinedOutput()
	if err != nil {
		t.Fatalf("cfgmerge no-change check failed: %v\n%s", err, string(chkOut))
	}
	if !strings.Contains(string(chkOut), "all match destination") {
		t.Fatalf("unexpected no-change output:\n%s", string(chkOut))
	}
}
