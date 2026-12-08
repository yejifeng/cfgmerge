package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
	"unsafe"
)

// 版本构建元数据，通常由 -ldflags "-X main.Version=..." 在编译期注入。
var (
	Version   = "dev"
	Commit    = "none"
	BuildTime = "unknown"
)

// 终端 ANSI 颜色仅在标准输出为字符设备时启用，避免污染管道、日志文件或重定向输出。
var (
	colorReset  string
	colorRed    string
	colorGreen  string
	colorYellow string
	colorCyan   string
)

// initColors 检测标准输出是否为字符设备，仅在交互终端启用 ANSI 转义着色。
func initColors() {
	if !isCharDevice(os.Stdout) {
		return
	}
	colorReset = "\x1b[0m"
	colorRed = "\x1b[31m"
	colorGreen = "\x1b[32m"
	colorYellow = "\x1b[33m"
	colorCyan = "\x1b[36m"
}

const (
	textSampleSize      = 64 * 1024               // 大文件单次抽样读取大小，平衡局部异常检测与内存占用
	fullTextCheckMax    = 1024 * 1024             // 小于等于 1MB 的文件执行完整字节与 UTF-8 校验
	largeTextStrideStep = 128 * 1024              // 超过 1MB 的文件按固定步长抽样扫描
	defaultTermRows     = 24                      // 无法获取终端高度时的默认行数回退值
	defaultTermCols     = 80                      // 无法获取终端宽度时的默认列数回退值
	maxInputLineLen     = 4096                    // 单行交互输入的最大长度上限，防止恶意长行耗尽内存
	pagerSizeRefreshRow = 16                      // 每输出 16 行刷新一次终端尺寸，减少频繁 ioctl 系统调用
	copyBufSize         = 64 * 1024               // 文件流拷贝与扫描缓冲区的基准容量
	defaultBackupBase   = "/var/backups/cfgmerge" // 默认独立备份根目录，避免污染 destRoot 目标树
)

// maxSymlinkSnapBytes 限制符号链接目标快照的最大字节数，防止超大目标拖垮备份或耗尽磁盘。
var maxSymlinkSnapBytes int64 = 16 * 1024 * 1024

// diffBin 与 sdiffBin 在启动时完成安全校验；若未找到通过安全校验的可执行文件，则置为空字符串并明确报错。
var (
	diffBin  = resolveToolBin("/usr/bin/diff", "diff")
	sdiffBin = resolveToolBin("/usr/bin/sdiff", "sdiff")
)

// hasWorldWritable 判断权限位是否包含全局可写 (0002)。
func hasWorldWritable(mode fs.FileMode) bool {
	return mode.Perm()&0o002 != 0
}

// hasGroupOrWorldWritable 判断权限位是否包含组可写或全局可写 (0022)。
func hasGroupOrWorldWritable(mode fs.FileMode) bool {
	return mode.Perm()&0o022 != 0
}

// verifyBinarySecurity 对外部可执行文件执行统一安全校验：
// 1. 必须是普通文件且禁止符号链接；
// 2. 禁止组可写或全局可写（绝对路径仅全局可写时允许告警后继续评估）；
// 3. 文件属主必须为 root (uid 0) 或当前有效用户 (euid)；
// 4. 所在目录必须为真实目录且禁止组/全局可写（sticky 目录除外，防止目录级替换劫持）。
func verifyBinarySecurity(path string, allowWorldWarnOnAbs bool) error {
	linfo, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return errors.New("symlink binary not allowed")
	}
	if !linfo.Mode().IsRegular() {
		return fmt.Errorf("not a regular file (mode %s)", linfo.Mode().String())
	}
	if hasGroupOrWorldWritable(linfo.Mode()) {
		if allowWorldWarnOnAbs && !hasGroupOrWorldWritable(linfo.Mode()&^0o002) && hasWorldWritable(linfo.Mode()) {
			fmt.Fprintf(os.Stderr, "Warning: %s is world-writable\n", path)
		} else {
			return errors.New("group/world-writable binary, possible PATH hijack")
		}
	}
	if st, ok := linfo.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if st.Uid != 0 && st.Uid != euid {
			return fmt.Errorf("untrusted owner uid %d", st.Uid)
		}
	}
	dir := filepath.Dir(path)
	dinfo, derr := os.Lstat(dir)
	if derr != nil {
		return fmt.Errorf("untrusted binary directory %s: %w", dir, derr)
	}
	if dinfo.Mode()&os.ModeSymlink != 0 || !dinfo.IsDir() {
		return fmt.Errorf("untrusted binary directory: %s", dir)
	}
	if hasGroupOrWorldWritable(dinfo.Mode()) && dinfo.Mode()&os.ModeSticky == 0 {
		return fmt.Errorf("binary directory is group/world-writable: %s", dir)
	}
	return nil
}

// resolveToolBin 优先校验绝对路径工具，不可用或校验不通过时按顺序扫描 PATH 寻找首个安全候选。
// 若绝对路径与 PATH 均无可用安全二进制，则返回空字符串而不是回退到不安全路径。
func resolveToolBin(absolute, name string) string {
	if _, err := os.Stat(absolute); err == nil {
		if vErr := verifyBinarySecurity(absolute, true); vErr == nil {
			return absolute
		}
		fmt.Fprintf(os.Stderr, "Warning: %s (%s) failed security check, searching PATH\n", name, absolute)
	}

	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" {
			continue
		}
		candidate := filepath.Join(dir, name)
		info, err := os.Lstat(candidate)
		if err != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			fmt.Fprintf(os.Stderr, "Warning: refusing %s from PATH (%s): symlink binary not allowed\n", name, candidate)
			continue
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
			continue
		}
		if vErr := verifyBinarySecurity(candidate, false); vErr != nil {
			fmt.Fprintf(os.Stderr, "Warning: refusing %s from PATH (%s): %v\n", name, candidate, vErr)
			continue
		}
		return candidate
	}
	fmt.Fprintf(os.Stderr, "Error: no trusted %s binary found (checked %s and PATH)\n", name, absolute)
	return ""
}

// termSession 统一管理终端 raw 模式恢复、信号处理、受控合并临时目录及临时文件生命周期。
type termSession struct {
	mu          sync.Mutex
	pendingTmp  string
	allTemps    map[string]struct{}
	mergeTmpDir string
	rawActive   bool
	rawFd       uintptr
	origTermios syscall.Termios
	restoreOnce sync.Once
	sigStopOnce sync.Once
	exitOnce    sync.Once
	stopSigCh   chan struct{}
	doneSigCh   chan struct{}
}

// newTermSession 创建交互会话并注册 SIGINT / SIGTERM 信号清理钩子。
func newTermSession() *termSession {
	s := &termSession{
		allTemps:  make(map[string]struct{}),
		stopSigCh: make(chan struct{}),
		doneSigCh: make(chan struct{}),
	}
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		defer close(s.doneSigCh)
		select {
		case <-sigCh:
			signal.Stop(sigCh)
			s.abortWithMessage("\nInterrupted by signal, cleaning up.", 1)
		case <-s.stopSigCh:
			signal.Stop(sigCh)
		}
	}()
	return s
}

// ensureMergeTmpDir 懒初始化当前会话专属的受限临时目录 (0700)，避免在共享 os.TempDir() 下直接暴露合并产物。
func (s *termSession) ensureMergeTmpDir() (string, error) {
	if s == nil {
		return os.MkdirTemp("", "cfgmerge.merge.*")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.mergeTmpDir != "" {
		if info, err := os.Lstat(s.mergeTmpDir); err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
			return s.mergeTmpDir, nil
		}
	}
	dir, err := os.MkdirTemp("", "cfgmerge.merge.*")
	if err != nil {
		return "", err
	}
	// 严格收敛目录权限为 0700，降低同机其他用户窥探或抢占临时合并文件的风险。
	if chErr := os.Chmod(dir, 0o700); chErr != nil {
		_ = os.RemoveAll(dir)
		return "", chErr
	}
	s.mergeTmpDir = dir
	return dir, nil
}

// removeMergeTmpDirIfEmpty 清理会话专属的空临时目录；若目录中留有用户需重试的合并文件则保留目录。
func (s *termSession) removeMergeTmpDirIfEmpty() {
	if s == nil {
		return
	}
	s.mu.Lock()
	dir := s.mergeTmpDir
	s.mu.Unlock()
	if dir == "" {
		return
	}
	entries, err := os.ReadDir(dir)
	if err == nil && len(entries) == 0 {
		if rErr := os.Remove(dir); rErr == nil {
			s.mu.Lock()
			if s.mergeTmpDir == dir {
				s.mergeTmpDir = ""
			}
			s.mu.Unlock()
		}
	}
}

// close 停止信号监听 goroutine、恢复终端状态并清理已追踪的临时文件。
func (s *termSession) close() {
	if s == nil {
		return
	}
	s.sigStopOnce.Do(func() {
		close(s.stopSigCh)
		<-s.doneSigCh
	})
	s.restoreTerminal()
	s.cleanupAll()
	s.removeMergeTmpDirIfEmpty()
}

// enableRawInput 记录当前处于非规范模式的终端 fd 与原始 termios 配置。
func (s *termSession) enableRawInput(fd uintptr, orig syscall.Termios) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.rawFd = fd
	s.origTermios = orig
	s.rawActive = true
	s.restoreOnce = sync.Once{}
	s.mu.Unlock()
}

// disableRawInput 恢复原始终端属性并清除 raw 模式标记。
func (s *termSession) disableRawInput() {
	if s == nil {
		return
	}
	s.restoreTerminal()
	s.mu.Lock()
	s.rawActive = false
	s.mu.Unlock()
}

// restoreTerminal 幂等地将终端恢复至启用 raw 模式前的 termios 状态。
// restoreOnce.Do 必须在持有 s.mu 时调用：enableRawInput 会在锁内重置该 Once，
// 若无锁保护，信号处理 goroutine 与主 goroutine 会并发读写 sync.Once 构成数据竞争。
func (s *termSession) restoreTerminal() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.rawActive {
		return
	}
	s.restoreOnce.Do(func() {
		restoreTermios(s.rawFd, &s.origTermios)
	})
}

// setPendingTmp 注册当前待确认/待安装的合并临时文件，并自动淘汰旧的未提交临时文件。
func (s *termSession) setPendingTmp(path string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingTmp != "" && s.pendingTmp != path {
		_ = os.Remove(s.pendingTmp)
		delete(s.allTemps, s.pendingTmp)
	}
	s.pendingTmp = path
	if path != "" {
		s.allTemps[path] = struct{}{}
	}
}

// detachPendingTmp 在安装失败时将临时文件从会话托管列表中脱离，以便保留在磁盘供用户排查或重试。
func (s *termSession) detachPendingTmp() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingTmp != "" {
		delete(s.allTemps, s.pendingTmp)
		s.pendingTmp = ""
	}
}

// cleanupPendingTmp 删除当前待处理的合并临时文件并重置 pendingTmp。
func (s *termSession) cleanupPendingTmp() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pendingTmp != "" {
		_ = os.Remove(s.pendingTmp)
		delete(s.allTemps, s.pendingTmp)
		s.pendingTmp = ""
	}
}

// cleanupAll 清理会话托管的所有临时文件。
func (s *termSession) cleanupAll() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for p := range s.allTemps {
		_ = os.Remove(p)
		delete(s.allTemps, p)
	}
	s.pendingTmp = ""
}

// abortWithMessage 使用 exitOnce 保证信号处理与输入中止路径并发触发时不会重入或乱序退出。
// 先执行终端恢复与临时文件清理，再将中止提示写入标准错误（stderr）并退出，
// 避免中止信息污染标准输出（stdout）或在重定向/管道场景下与正常输出混杂。
func (s *termSession) abortWithMessage(msg string, code int) {
	if s == nil {
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(code)
	}
	s.exitOnce.Do(func() {
		s.disableRawInput()
		s.cleanupAll()
		s.removeMergeTmpDirIfEmpty()
		// 中止/异常中断说明属于诊断与终止提示，统一输出到 stderr 以保持 stdout 整洁。
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(code)
	})
}

// makeBackupRoot 生成隔离的备份子目录（使用默认备份根目录 defaultBackupBase）。
func makeBackupRoot(destRoot string) string {
	return makeBackupRootWithBase(destRoot, defaultBackupBase)
}

// makeBackupRootWithBase 在指定的备份基目录下生成隔离的备份子目录。
// 当 destRoot 为 "/" 时写入 <backupBase>/<ts>；当 destRoot 为非根目录时，将 destRoot 路径映射
// 到 <backupBase>/runs/<ts>/<mapped_dest>，避免在 destRoot 内部创建备份目录污染目标树。
func makeBackupRootWithBase(destRoot, backupBase string) string {
	cleanBase := filepath.Clean(backupBase)
	if cleanBase == "" || cleanBase == "." {
		cleanBase = defaultBackupBase
	}
	ts := time.Now().Format("20060102_150405.000000000")
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err == nil {
		ts = ts + "-" + hex.EncodeToString(suffix[:])
	}
	cleanedDest := filepath.Clean(destRoot)
	if cleanedDest == "/" || cleanedDest == "." {
		return filepath.Join(cleanBase, ts)
	}
	relDest := strings.TrimPrefix(cleanedDest, string(filepath.Separator))
	if relDest == "" {
		return filepath.Join(cleanBase, ts)
	}
	return filepath.Join(cleanBase, "runs", ts, relDest)
}

// isOutsideRel 判断相对路径是否越界到父目录之外。
func isOutsideRel(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// validateRelPath 校验相对路径必须为严格位于根目录内部的相对路径，拒绝绝对路径与上级穿越。
func validateRelPath(rel string) error {
	cleaned := filepath.Clean(rel)
	if cleaned == "." || filepath.IsAbs(cleaned) || isOutsideRel(cleaned) {
		return fmt.Errorf("invalid relative path %q: escapes staged root", rel)
	}
	return nil
}

// hasDangerousNameRune 识别控制字符与 Unicode 双向格式字符
// （U+061C、U+200E..U+200F、U+202A..U+202E、U+2066..U+2069），
// 防止终端转义注入与视觉顺序欺骗攻击。
func hasDangerousNameRune(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	switch r {
	case 0x061C, 0x200E, 0x200F: // ALM, LRM, RLM
		return true
	}
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

// hasUnsafeFileName 检测字符串中是否包含危险控制字符或双向覆写字符。
func hasUnsafeFileName(name string) bool {
	for _, r := range name {
		if hasDangerousNameRune(r) {
			return true
		}
	}
	return false
}

// checkDirEntry 校验单个已存在路径组件是否为目录且非符号链接。
// allowDarwinVar 允许 macOS (darwin) 上 "/var"（指向 /private/var 的系统目录链接）继续向下遍历。
func checkDirEntry(cur string, allowDarwinVar bool) error {
	info, err := os.Lstat(cur)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if allowDarwinVar && runtime.GOOS == "darwin" && cur == "/var" {
			if targetInfo, serr := os.Stat(cur); serr == nil && targetInfo.IsDir() {
				return nil
			}
		}
		return fmt.Errorf("refusing to traverse symlink directory: %s", cur)
	}
	if !info.IsDir() {
		return fmt.Errorf("path component is not a directory: %s", cur)
	}
	return nil
}

// walkPathComponents 逐级遍历 relPath 的路径组件，统一执行目录/符号链接检查与可选创建。
func walkPathComponents(startPrefix, relPath string, perm fs.FileMode, createMissing bool, allowDarwinVar bool) error {
	cleaned := filepath.Clean(relPath)
	if cleaned == "." || cleaned == "" {
		return nil
	}
	cur := startPrefix
	for _, part := range strings.Split(cleaned, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur = filepath.Join(cur, part)
		}
		if createMissing {
			info, err := os.Lstat(cur)
			if os.IsNotExist(err) {
				if mkErr := os.Mkdir(cur, perm); mkErr != nil {
					return mkErr
				}
				continue
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing to traverse symlink directory: %s", cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("path component is not a directory: %s", cur)
			}
			continue
		}
		if err := checkDirEntry(cur, allowDarwinVar); err != nil {
			return err
		}
	}
	return nil
}

// walkAndEnsureNoSymlink 逐级校验目录组件是否为目录且非符号链接；
// 当 createMissing 为 true 时在不存在的层级创建目录。
func walkAndEnsureNoSymlink(rootDir, subRel string, perm fs.FileMode, createMissing bool) error {
	cleanSub := filepath.Clean(subRel)
	if cleanSub == "." || cleanSub == "" {
		return nil
	}
	return walkPathComponents(filepath.Clean(rootDir), cleanSub, perm, createMissing, false)
}

// verifyPathChainNoSymlink 逐级检查路径组件是否均为非符号链接目录。
// 在 macOS (darwin) 上，/var 是指向 /private/var 的系统级符号链接；遇到 "/var" 且其指向真实目录时
// 允许继续向下检查后续组件，同时仍会对其他符号链接目录与后续越权链接严格拦截。
func verifyPathChainNoSymlink(absOrCleanPath string) error {
	cleaned := filepath.Clean(absOrCleanPath)
	if cleaned == "." || cleaned == "" {
		return nil
	}
	start := ""
	if filepath.IsAbs(cleaned) {
		start = string(filepath.Separator)
	}
	return walkPathComponents(start, cleaned, 0, false, true)
}

// ensureDirNoSymlink 对相对 baseDir 的子目录逐级创建并拒绝符号链接遍历；
// 若 requireChainClean 为 true，还会校验 baseDir 自身完整链路不包含符号链接。
func ensureDirNoSymlink(baseDir, subRel string, perm fs.FileMode, requireChainClean bool) error {
	cleanBase := filepath.Clean(baseDir)
	if requireChainClean {
		if err := verifyPathChainNoSymlink(cleanBase); err != nil {
			return err
		}
	}
	info, err := os.Lstat(cleanBase)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if mkErr := os.MkdirAll(cleanBase, perm); mkErr != nil {
			return mkErr
		}
		if requireChainClean {
			if err := verifyPathChainNoSymlink(cleanBase); err != nil {
				return err
			}
		}
	} else if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to traverse symlink directory: %s", cleanBase)
	} else if !info.IsDir() {
		return fmt.Errorf("base path is not a directory: %s", cleanBase)
	}
	return walkAndEnsureNoSymlink(cleanBase, subRel, perm, true)
}

// ensureParentDir 确保 targetParent 目录存在且不存在符号链接目录穿越。
// 当 targetParent 位于 rootDir 内部时，允许系统级符号链接前缀（如 macOS /var -> /private/var 或测试 TMPDIR），
// 仅对 rootDir 下的子组件严格禁止符号链接；当 targetParent 超出 rootDir 时，校验完整路径链路无符号链接。
func ensureParentDir(rootDir, targetParent string, perm fs.FileMode) error {
	cleanRoot := filepath.Clean(rootDir)
	cleanParent := filepath.Clean(targetParent)
	if rel, err := filepath.Rel(cleanRoot, cleanParent); err == nil && rel != "." && !isOutsideRel(rel) {
		return ensureDirNoSymlink(cleanRoot, rel, perm, false)
	}
	return ensureDirNoSymlink(cleanParent, ".", perm, true)
}

// resolveBackupPath 将目标路径映射到隔离备份根目录下，并严格校验结果不发生路径越界。
func resolveBackupPath(backupRoot, dst string) (string, error) {
	cleanRoot := filepath.Clean(backupRoot)
	cleanedDst := filepath.Clean(dst)
	if cleanedDst == "." || isOutsideRel(cleanedDst) {
		return "", fmt.Errorf("invalid destination path for backup: %q", dst)
	}
	relDst := strings.TrimPrefix(cleanedDst, string(filepath.Separator))
	if relDst == "" || relDst == "." || isOutsideRel(relDst) {
		return "", fmt.Errorf("invalid destination path for backup: %q", dst)
	}
	bakPath := filepath.Join(cleanRoot, relDst)
	relCheck, err := filepath.Rel(cleanRoot, bakPath)
	if err != nil || relCheck == "." || isOutsideRel(relCheck) {
		return "", fmt.Errorf("backup path escapes backup root: %s", bakPath)
	}
	return bakPath, nil
}

type promptResult int

const (
	promptContinue promptResult = iota // 当前文件停留在当前交互轮次（如刚看完 diff/hash 再次提示）
	promptNextFile                     // 结束当前文件处理，进入下一个条目
	promptAbort                        // 终止整个合并会话
)

// promptOption 定义交互提示中的动作选项，统一不同场景的交互循环与输入校验。
type promptOption struct {
	key     string
	handler func() (promptResult, bool)
}

// runPromptLoop 驱动标准交互菜单循环：匹配注册选项、处理跳过 (s/空行) 与退出 (q)，并对非法输入给出提示。
func runPromptLoop(prompt, invalidMsg string, session *termSession, options []promptOption) promptResult {
	for {
		ans := strings.ToLower(promptAction(prompt, session))
		matched := false
		for _, opt := range options {
			if ans == opt.key {
				matched = true
				if res, handled := opt.handler(); handled {
					return res
				}
				break
			}
		}
		if matched {
			continue
		}
		switch ans {
		case "s", "":
			fmt.Println("  -> Skipped")
			return promptNextFile
		case "q":
			session.cleanupPendingTmp()
			fmt.Println("Aborted.")
			return promptAbort
		default:
			fmt.Println(invalidMsg)
		}
	}
}

// runInstallAction 封装单次安装动作执行与统一错误输出。
func runInstallAction(srcFile, dstFile, destRoot, backupRoot, verb string, stripSpecialBits bool) {
	if err := installFileWithOptions(srcFile, dstFile, destRoot, backupRoot, stripSpecialBits); err != nil {
		fmt.Fprintf(os.Stderr, "  -> %s failed: %v\n", verb, err)
	}
}

// handleNewFilePrompt 处理新增文件的交互确认。
func handleNewFilePrompt(srcFile, dstFile, destRoot, backupRoot string, session *termSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall new file  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, s, or q.",
		session,
		[]promptOption{
			newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, "Install", true),
		},
	)
}

// handleBinaryPrompt 处理二进制差异文件的交互确认与哈希重查。
func handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot string, dstMeta, srcMeta *fileInspectMeta, session *termSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall overwrite  [h]ash again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, h, s, or q.",
		session,
		[]promptOption{
			newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, "Update", true),
			{
				key: "h",
				handler: func() (promptResult, bool) {
					printBinaryComparisonWithMeta(dstFile, srcFile, dstMeta, srcMeta)
					return promptContinue, false
				},
			},
		},
	)
}

// previewAndConfirmMergedFile 展示合并后临时文件与目标文件的差异，并询问用户是否安装。
func previewAndConfirmMergedFile(dstFile, mergedTmp string, dryRun bool, session *termSession) bool {
	fmt.Println("--- Merged Result Preview ---")
	showColorDiff(dstFile, mergedTmp, !dryRun, session)
	if strings.ToLower(promptAction("Install merged file? [y/n] > ", session)) != "y" {
		session.cleanupPendingTmp()
		return false
	}
	return true
}

// installMergedTempFile 安装合并产物（默认剥离特权位）；若安装失败则脱离托管并保留临时文件便于重试。
func installMergedTempFile(mergedTmp, dstFile, destRoot, backupRoot string, session *termSession) promptResult {
	if err := installFileWithOptions(mergedTmp, dstFile, destRoot, backupRoot, true); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
		modeStr := "0600"
		if info, sErr := os.Stat(mergedTmp); sErr == nil {
			modeStr = modeOctal(info.Mode())
		}
		fmt.Printf("  -> Merged file kept for retry (mode %s): %s\n", modeStr, mergedTmp)
		session.detachPendingTmp()
		return promptNextFile
	}
	session.cleanupPendingTmp()
	return promptNextFile
}

// handleMergeAction 编排交互式 sdiff 合并、结果预览确认与安装流程。
func handleMergeAction(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *termSession) (promptResult, bool) {
	mergedTmp, ok := runSdiffMerge(dstFile, srcFile, session)
	if !ok {
		return promptContinue, false
	}
	if !previewAndConfirmMergedFile(dstFile, mergedTmp, dryRun, session) {
		return promptContinue, false
	}
	return installMergedTempFile(mergedTmp, dstFile, destRoot, backupRoot, session), true
}

// handleTextDiffPrompt 处理文本差异文件的交互动作（覆盖、sdiff 合并、重看 diff、跳过、退出）。
func handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *termSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall overwrite  [m]erge (sdiff)  [d]iff again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, m, d, s, or q.",
		session,
		[]promptOption{
			newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, "Update", true),
			{
				key: "m",
				handler: func() (promptResult, bool) {
					return handleMergeAction(srcFile, dstFile, destRoot, backupRoot, dryRun, session)
				},
			},
			{
				key: "d",
				handler: func() (promptResult, bool) {
					showColorDiff(dstFile, srcFile, !dryRun, session)
					return promptContinue, false
				},
			},
		},
	)
}

// validatePathNoUnsafeRunes 校验路径参数不包含控制字符或 Unicode BiDi 字符。
func validatePathNoUnsafeRunes(label, p string) error {
	if hasUnsafeFileName(p) {
		return fmt.Errorf("%s path contains control or unsafe characters: %q", label, p)
	}
	return nil
}

// fatal 向标准错误输出格式化错误并以退出码 1 终止进程。
func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format, args...)
	os.Exit(1)
}

// newInstallPromptOption 构造触发文件安装并在完成后推进至下一条目的交互选项。
func newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, verb string, stripSpecialBits bool) promptOption {
	return promptOption{
		key: "i",
		handler: func() (promptResult, bool) {
			runInstallAction(srcFile, dstFile, destRoot, backupRoot, verb, stripSpecialBits)
			return promptNextFile, true
		},
	}
}

// printEntryBanner 输出条目分隔头、着色状态标签与目标路径。
func printEntryBanner(pager *linePager, color, tag, dstFile string) {
	pager.Println("==================================================================")
	pager.Println(fmt.Sprintf("%s%s%s %s", color, tag, colorReset, dstFile))
	pager.Println("------------------------------------------------------------------")
}

// parseCLIArgs 解析命令行标志与位置参数，并校验 stagedDir 与 destRoot 是否为有效目录。
func parseCLIArgs() (stagedDir, destRoot, backupBase string, dryRun bool) {
	var showVersion bool
	flag.StringVar(&backupBase, "backup-dir", defaultBackupBase, "Base directory for isolated backups")
	flag.StringVar(&backupBase, "b", defaultBackupBase, "Alias for --backup-dir")
	flag.BoolVar(&dryRun, "dry-run", false, "Preview new and modified files without writing or backing up")
	flag.BoolVar(&dryRun, "n", false, "Alias for --dry-run")
	flag.BoolVar(&showVersion, "version", false, "Print version information and exit")
	flag.BoolVar(&showVersion, "v", false, "Alias for --version")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [options] <staged_dir> [dest_root, default /]\n\nOptions:\n", filepath.Base(os.Args[0]))
		flag.PrintDefaults()
	}
	flag.Parse()

	if showVersion {
		fmt.Printf("cfgmerge %s (commit: %s, built: %s)\n", Version, Commit, BuildTime)
		os.Exit(0)
	}

	args := flag.Args()
	if len(args) < 1 {
		flag.Usage()
		os.Exit(1)
	}
	if len(args) > 2 {
		fmt.Fprintf(os.Stderr, "Error: too many arguments (expected <staged_dir> [dest_root])\n\n")
		flag.Usage()
		os.Exit(1)
	}

	stagedDir = filepath.Clean(args[0])
	destRoot = "/"
	if len(args) >= 2 {
		destRoot = filepath.Clean(args[1])
	}

	backupBase = filepath.Clean(backupBase)
	if backupBase == "" || backupBase == "." {
		backupBase = defaultBackupBase
	}

	for _, target := range []struct {
		label string
		path  string
	}{
		{"staged directory", stagedDir},
		{"destination root", destRoot},
		{"backup base directory", backupBase},
	} {
		if err := validatePathNoUnsafeRunes(target.label, target.path); err != nil {
			fatal("Error: %v\n", err)
		}
	}

	for _, dirCheck := range []struct {
		label string
		path  string
	}{
		{"staged directory", stagedDir},
		{"destination root", destRoot},
	} {
		if info, err := os.Stat(dirCheck.path); err != nil || !info.IsDir() {
			fatal("Error: %s does not exist or is not a directory: %s\n", dirCheck.label, dirCheck.path)
		}
	}
	return stagedDir, destRoot, backupBase, dryRun
}

// collectStagedFiles 递归收集待合并目录中的相对文件路径，跳过 VCS 元数据目录与常见忽略文件，
// 并过滤含危险控制字符/BiDi 字符的条目。
func collectStagedFiles(stagedDir string) ([]string, error) {
	var relPaths []string
	err := filepath.WalkDir(stagedDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if hasUnsafeFileName(name) {
			fmt.Fprintf(os.Stderr, "Skip: control or unsafe character in file name: %q\n", path)
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			switch name {
			case ".git", ".svn", ".hg", "CVS", ".DS_Store":
				return filepath.SkipDir
			}
			return nil
		}
		switch name {
		case ".DS_Store", ".gitignore", ".gitattributes", ".gitmodules":
			return nil
		}
		rel, err := filepath.Rel(stagedDir, path)
		if err != nil {
			return err
		}
		if err := validateRelPath(rel); err != nil {
			return err
		}
		relPaths = append(relPaths, rel)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(relPaths)
	return relPaths, nil
}

// fileInspectMeta 缓存单次条目对比时的元信息、符号链接目标、文本检测结果与 SHA-256 摘要，
// 避免同一条目在分类、相同内容判定与后续展示阶段重复执行 Lstat / Readlink / 磁盘 I/O。
type fileInspectMeta struct {
	path       string
	info       fs.FileInfo
	isText     bool
	hasText    bool
	sha256Hex  string
	sha256Err  error
	hasHash    bool
	linkTarget string
	linkErr    error
	hasLink    bool
}

// newFileInspectMeta 构造条目元信息缓存对象。
func newFileInspectMeta(path string, info fs.FileInfo) *fileInspectMeta {
	return &fileInspectMeta{
		path: path,
		info: info,
	}
}

// ensureText 懒加载并缓存纯文本判定结果。
func (m *fileInspectMeta) ensureText() bool {
	if m.hasText {
		return m.isText
	}
	m.isText = isPlainTextFileWithInfo(m.path, m.info)
	m.hasText = true
	return m.isText
}

// ensureSHA256 懒加载并缓存文件 SHA-256 十六进制摘要。
func (m *fileInspectMeta) ensureSHA256() (string, error) {
	if m.hasHash {
		return m.sha256Hex, m.sha256Err
	}
	m.sha256Hex, m.sha256Err = sha256File(m.path)
	m.hasHash = true
	return m.sha256Hex, m.sha256Err
}

// ensureReadlink 懒加载并缓存符号链接的 os.Readlink 目标路径。
func (m *fileInspectMeta) ensureReadlink() (string, error) {
	if m.hasLink {
		return m.linkTarget, m.linkErr
	}
	m.linkTarget, m.linkErr = os.Readlink(m.path)
	m.hasLink = true
	return m.linkTarget, m.linkErr
}

// processEntry 对比单个相对路径在 stagedDir 与 destRoot 中的状态，完成预览与交互处理。
func processEntry(rel, stagedDir, destRoot, backupRoot string, dryRun bool, session *termSession) (changed bool, abort bool) {
	srcFile := filepath.Join(stagedDir, rel)
	dstFile := filepath.Join(destRoot, rel)

	dstLstat, err := os.Lstat(dstFile)
	if os.IsNotExist(err) {
		var srcMeta *fileInspectMeta
		if srcLstat, sErr := os.Lstat(srcFile); sErr == nil {
			srcMeta = newFileInspectMeta(srcFile, srcLstat)
		}
		pager := newLinePager(!dryRun, session)
		printEntryBanner(pager, colorGreen, "[NEW FILE]", dstFile)
		printPreviewWithPagerMeta(srcFile, srcMeta, pager)
		pager.Flush()
		fmt.Println("------------------------------------------------------------------")

		if dryRun {
			fmt.Printf("%s[DRY-RUN] Would install new file -> %s%s\n", colorCyan, dstFile, colorReset)
			return true, false
		}
		return true, handleNewFilePrompt(srcFile, dstFile, destRoot, backupRoot, session) == promptAbort
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error inspecting destination (%s): %v\n", dstFile, err)
		return false, false
	}

	srcLstat, srcErr := os.Lstat(srcFile)
	if srcErr != nil {
		fmt.Fprintf(os.Stderr, "Error inspecting source (%s): %v\n", srcFile, srcErr)
		return false, false
	}

	srcMeta := newFileInspectMeta(srcFile, srcLstat)
	dstMeta := newFileInspectMeta(dstFile, dstLstat)
	if isSameContentWithMeta(srcMeta, dstMeta) {
		return false, false
	}

	// 仅在内容确实不同时才按需触发文本属性检测，减少相同文件的无谓扫描。
	isBinary := !srcMeta.ensureText() || !dstMeta.ensureText()
	fmt.Println("==================================================================")
	if isBinary {
		fmt.Printf("%s[BINARY DIFF DETECTED]%s %s\n", colorYellow, colorReset, dstFile)
		fmt.Println("------------------------------------------------------------------")
		printBinaryComparisonWithMeta(dstFile, srcFile, dstMeta, srcMeta)
		fmt.Println("------------------------------------------------------------------")

		if dryRun {
			fmt.Printf("%s[DRY-RUN] Binary SHA256 differs; pending overwrite -> %s%s\n", colorCyan, dstFile, colorReset)
			return true, false
		}
		return true, handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot, dstMeta, srcMeta, session) == promptAbort
	}

	pager := newLinePager(!dryRun, session)
	printEntryBanner(pager, colorYellow, "[DIFF DETECTED]", dstFile)
	showColorDiffWithPager(dstFile, srcFile, pager)
	pager.Flush()
	fmt.Println("------------------------------------------------------------------")

	if dryRun {
		fmt.Printf("%s[DRY-RUN] Content differs; pending merge or overwrite -> %s%s\n", colorCyan, dstFile, colorReset)
		return true, false
	}
	return true, handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot, dryRun, session) == promptAbort
}

// main 协调命令行解析、会话初始化、暂存文件收集与逐条对比合并流程。
func main() {
	initColors()
	stagedDir, destRoot, backupBase, dryRun := parseCLIArgs()

	if dryRun {
		fmt.Printf("%s[DRY-RUN mode enabled: previewing changes only, no files will be modified]%s\n", colorCyan, colorReset)
	}

	backupRoot := makeBackupRootWithBase(destRoot, backupBase)
	session := newTermSession()
	defer session.close()

	relPaths, err := collectStagedFiles(stagedDir)
	if err != nil {
		fatal("Error walking staged directory: %v\n", err)
	}

	total := len(relPaths)
	if total == 0 {
		fmt.Println("No files found in staged directory.")
		return
	}

	changed := 0
	for _, rel := range relPaths {
		didChange, abort := processEntry(rel, stagedDir, destRoot, backupRoot, dryRun, session)
		if didChange {
			changed++
		}
		if abort {
			return
		}
	}

	fmt.Println("==================================================================")
	if dryRun {
		fmt.Printf("%s[DRY-RUN COMPLETE]%s Scanned %d file(s), found %d new or modified item(s) (no changes applied).\n", colorCyan, colorReset, total, changed)
	} else if changed == 0 {
		fmt.Printf("Check complete: scanned %d file(s), all match destination.\n", total)
	} else {
		fmt.Printf("Done: scanned %d file(s), found %d change(s); \nBackup: %s\n", total, changed, backupRoot)
	}
}

// winsize 对应 TIOCGWINSZ ioctl 返回的终端行列与像素尺寸结构体。
type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

// isCharDevice 判断给定文件句柄是否指向字符设备（如 TTY）。
func isCharDevice(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

// getTerminalSize 查询当前终端行列数，失败或数值异常时回退至默认尺寸。
func getTerminalSize() (rows int, cols int) {
	rows, cols = defaultTermRows, defaultTermCols
	var ws winsize
	_, _, errno := syscall.Syscall(
		syscall.SYS_IOCTL,
		os.Stdout.Fd(),
		uintptr(syscall.TIOCGWINSZ),
		uintptr(unsafe.Pointer(&ws)),
	)
	if errno == 0 {
		if ws.Row > 2 {
			rows = int(ws.Row)
		}
		if ws.Col > 0 {
			cols = int(ws.Col)
		}
	}
	return rows, cols
}

// isWideRune 判断 Unicode 码点在终端中是否通常占用双列宽度（如 CJK、全角符号）。
func isWideRune(r rune) bool {
	if r < 0x1100 {
		return false
	}
	return (r >= 0x1100 && r <= 0x115F) ||
		r == 0x2329 || r == 0x232A ||
		(r >= 0x2E80 && r <= 0x303E) ||
		(r >= 0x3040 && r <= 0xA4CF && r != 0x303F) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x20000 && r <= 0x3FFFD)
}

// lineRows 计算单行文本（含 ANSI 转义序列、制表符与宽字符）在指定列宽下折算的终端行数。
func lineRows(s string, width int) int {
	if width <= 0 {
		width = defaultTermCols
	}
	// 快速路径：纯可打印 ASCII 且无控制/转义字符时，字节长度即终端列数。
	fastASCII := true
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x7F {
			fastASCII = false
			break
		}
	}
	if fastASCII {
		if len(s) == 0 {
			return 1
		}
		return (len(s) + width - 1) / width
	}

	col := 0
	inEsc := false
	inCSI := false
	for _, r := range s {
		if inCSI {
			if r >= '@' && r <= '~' {
				inCSI = false
			}
			continue
		}
		if inEsc {
			inEsc = false
			if r == '[' {
				inCSI = true
			}
			continue
		}
		if r == '\x1b' {
			inEsc = true
			continue
		}
		if r == '\t' {
			col += 8 - (col % 8)
			continue
		}
		if isWideRune(r) {
			if col > 0 && col%width == width-1 {
				col++
			}
			col += 2
		} else {
			col++
		}
	}
	if col == 0 {
		return 1
	}
	return (col + width - 1) / width
}

// restoreTermios 将指定 fd 的终端属性恢复为 orig。
func restoreTermios(fd uintptr, orig *syscall.Termios) {
	_, _, _ = syscall.Syscall6(syscall.SYS_IOCTL, fd, termiosIoctlSet(), uintptr(unsafe.Pointer(orig)), 0, 0, 0)
}

// waitForSpace 在非规范模式下等待空格翻页或 q 跳过；遇到 EOF 或中断键时恢复终端并清理后退出。
func waitForSpace(session *termSession) bool {
	fd := os.Stdin.Fd()
	var orig syscall.Termios
	_, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, termiosIoctlGet(), uintptr(unsafe.Pointer(&orig)), 0, 0, 0)
	hasTermios := errno == 0
	if hasTermios {
		raw := orig
		raw.Lflag &^= syscall.ECHO | syscall.ICANON
		raw.Cc[syscall.VMIN] = 1
		raw.Cc[syscall.VTIME] = 0
		// 先登记 orig 再切 raw：信号落在两步之间时 abort 路径仍能恢复终端。
		session.enableRawInput(fd, orig)
		restoreTermios(fd, &raw)
		defer session.disableRawInput()
	}

	var buf [1]byte
	for {
		n, err := os.Stdin.Read(buf[:])
		if err != nil {
			session.abortWithMessage("\nInput stream closed (EOF), aborting.", 1)
		}
		if n == 0 {
			continue
		}
		switch buf[0] {
		case ' ':
			return false
		case 'q', 'Q':
			return true
		case 0x03, 0x04:
			session.abortWithMessage("\nAborted.", 1)
		}
	}
}

// linePager 负责终端交互输出的分页控制，延迟输出最后一行以便配合尾部分隔线或提示。
type linePager struct {
	enabled    bool
	skipped    bool
	linesShown int
	rows       int
	cols       int
	sinceCheck int
	pending    string
	hasPending bool
	session    *termSession
}

// newLinePager 构造分页器；仅当启用分页且 stdin/stdout 均为字符设备时生效。
func newLinePager(enable bool, session *termSession) *linePager {
	r, c := getTerminalSize()
	return &linePager{
		enabled: enable && isCharDevice(os.Stdout) && isCharDevice(os.Stdin),
		rows:    r,
		cols:    c,
		session: session,
	}
}

// currentSize 按间隔刷新终端尺寸，避免逐行触发 ioctl。
func (p *linePager) currentSize() (int, int) {
	if p.sinceCheck == 0 || p.sinceCheck >= pagerSizeRefreshRow {
		p.rows, p.cols = getTerminalSize()
		p.sinceCheck = 0
	}
	p.sinceCheck++
	return p.rows, p.cols
}

// emitLine 输出单行并在达到页高上限时暂停等待用户翻页或跳过当前预览。
func (p *linePager) emitLine(line string) {
	if p.skipped {
		return
	}
	rows, cols := p.currentSize()
	pageSize := rows - 1
	if pageSize < 5 {
		pageSize = 5
	}
	need := lineRows(line, cols)
	if p.linesShown > 0 && p.linesShown+need > pageSize {
		fmt.Printf("%s-- More -- (Press SPACE for next page, q to skip preview)%s", colorCyan, colorReset)
		quitPreview := waitForSpace(p.session)
		fmt.Print("\r\x1b[K")
		p.linesShown = 0
		p.sinceCheck = 0
		if quitPreview {
			p.skipped = true
			return
		}
	}
	fmt.Println(line)
	p.linesShown += need
}

// Println 将一行内容送入分页器缓冲；未启用分页时直接打印。
func (p *linePager) Println(line string) {
	if p.skipped {
		return
	}
	if !p.enabled {
		fmt.Println(line)
		return
	}
	if p.hasPending {
		p.emitLine(p.pending)
	}
	p.pending = line
	p.hasPending = true
}

// Flush 将最后一行暂存内容刷出到终端。
func (p *linePager) Flush() {
	if !p.enabled || p.skipped || !p.hasPending {
		p.hasPending = false
		return
	}
	p.emitLine(p.pending)
	p.hasPending = false
}

// readInputLine 从标准输入读取一行并去除首尾空白，受 maxInputLineLen 限制单行长度。
// 直接读取 os.Stdin 而非每次新建 bufio.Reader，避免预读缓冲吞掉多轮交互或测试管道中的后续字节。
func readInputLine() (string, bool) {
	line := make([]byte, 0, 64)
	var buf [1]byte
	for {
		n, err := os.Stdin.Read(buf[:])
		if n > 0 {
			if buf[0] == '\n' {
				return strings.TrimSpace(string(line)), true
			}
			if len(line) < maxInputLineLen {
				line = append(line, buf[0])
			}
		}
		if err != nil {
			if len(line) == 0 {
				return "", false
			}
			return strings.TrimSpace(string(line)), true
		}
	}
}

// promptAction 打印交互提示并读取用户输入；遇到 EOF 时中止会话。
func promptAction(prompt string, session *termSession) string {
	fmt.Print(prompt)
	ans, ok := readInputLine()
	if !ok {
		session.abortWithMessage("\nInput stream closed (EOF), aborting.", 1)
	}
	return ans
}

// validateTextSample 校验文本样本：拒绝 NUL 字节与异常控制字符，
// 对尾部可能被截断的多字节 UTF-8 序列回退后再校验合法性。
func validateTextSample(sample []byte, stripBOM bool) bool {
	s := sample
	if stripBOM && bytes.HasPrefix(s, []byte{0xEF, 0xBB, 0xBF}) {
		s = s[3:]
	}
	if bytes.IndexByte(s, 0x00) != -1 {
		return false
	}
	checkSlice := s
	if len(checkSlice) > 0 && !utf8.FullRune(checkSlice) {
		for i := 1; i < utf8.UTFMax && i <= len(checkSlice); i++ {
			if utf8.RuneStart(checkSlice[len(checkSlice)-i]) {
				checkSlice = checkSlice[:len(checkSlice)-i]
				break
			}
		}
	}
	if !utf8.Valid(checkSlice) {
		return false
	}
	return !hasAbnormalControlChars(checkSlice)
}

// readSampleAt 定位到指定偏移读取样本缓冲区并执行文本合法性校验。
func readSampleAt(f *os.File, offset int64, buf []byte, stripBOM bool) bool {
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return false
		}
	}
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false
	}
	return validateTextSample(buf[:n], stripBOM)
}

// isPlainTextFile 判断指定路径是否为合法纯文本普通文件（拒绝符号链接与特殊文件）。
func isPlainTextFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return isPlainTextFileWithInfo(path, info)
}

// isPlainTextFileWithInfo 复用已获取的 Lstat 元信息判断文件是否为纯文本，避免重复 Lstat。
// 超过 fullTextCheckMax（1MB）的大文件采用步长抽样以兼顾性能与内存占用（存在极端间隙漏检的折中说明）。
func isPlainTextFileWithInfo(path string, info fs.FileInfo) bool {
	if info == nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false
	}
	if info.Size() == 0 {
		return true
	}

	f, err := openRegularFile(path)
	if err != nil {
		return false
	}
	defer f.Close()

	if info.Size() <= fullTextCheckMax {
		data, err := io.ReadAll(f)
		if err != nil {
			return false
		}
		return validateTextSample(data, true)
	}

	buf := make([]byte, textSampleSize)
	if !readSampleAt(f, 0, buf, true) {
		return false
	}
	for offset := int64(largeTextStrideStep); offset < info.Size(); offset += int64(largeTextStrideStep) {
		if !readSampleAt(f, offset, buf, false) {
			return false
		}
	}
	if tailOffset := info.Size() - int64(textSampleSize); tailOffset > int64(textSampleSize) {
		if !readSampleAt(f, tailOffset, buf, false) {
			return false
		}
	}
	return true
}

// sanitizeText 将危险控制字符与 BiDi 覆写字符转义为可读字面量，同时保留正常的 \t 与 \n。
func sanitizeText(s string) string {
	dirty := false
	for _, r := range s {
		if hasDangerousNameRune(r) && r != '\t' && r != '\n' {
			dirty = true
			break
		}
	}
	if !dirty {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n':
			b.WriteRune(r)
		case hasDangerousNameRune(r):
			if r < 0x100 {
				fmt.Fprintf(&b, "\\x%02X", r)
			} else {
				fmt.Fprintf(&b, "\\u%04X", r)
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// hasAbnormalControlChars 检查字节切片中是否存在除常见空白符 (\t, \n, \f, \r) 外的 ASCII 控制字符。
func hasAbnormalControlChars(data []byte) bool {
	for _, b := range data {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\f' && b != '\r' {
			return true
		}
	}
	return false
}

// fileModeMeta 封装已存在普通文件的属主与权限元信息，简化备份与安装传参。
type fileModeMeta struct {
	uid   int
	gid   int
	mode  fs.FileMode
	valid bool
}

// metaFromStatInfo 从普通文件的 FileInfo 提取属主与权限位元数据。
// stripSpecial 为 true 时剥离 setuid/setgid/sticky 特权位，遵循最小权限原则。
func metaFromStatInfo(info fs.FileInfo, stripSpecial bool) fileModeMeta {
	if info == nil || !info.Mode().IsRegular() {
		return fileModeMeta{}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileModeMeta{}
	}
	return fileModeMeta{
		uid:   int(st.Uid),
		gid:   int(st.Gid),
		mode:  permBits(info.Mode(), stripSpecial),
		valid: true,
	}
}

// applyOwnershipAndMode 向目标文件应用属主与权限位，并返回是否完整还原元数据。
// 任一步骤失败均输出明确告警，避免在未成功还原时误报元数据已完整保留。
func applyOwnershipAndMode(path string, uid, gid int, mode fs.FileMode, label string) bool {
	if err := os.Chown(path, uid, gid); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Warning: %s failed (%d:%d): %v (mode %s)\n", label, uid, gid, err, modeOctal(mode))
		return false
	}
	if err := os.Chmod(path, mode); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Warning: failed to restore permission bits (%s): %v\n", modeOctal(mode), err)
		return false
	}
	return true
}

// specialBits 提取 setuid / setgid / sticky 特殊权限位。
func specialBits(m fs.FileMode) fs.FileMode {
	return m & (os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

// permBits 组合权限位；当 stripSpecial 为 true 时剥离 setuid/setgid/sticky 位。
func permBits(m fs.FileMode, stripSpecial bool) fs.FileMode {
	if stripSpecial {
		return m.Perm()
	}
	return m.Perm() | specialBits(m)
}

// modeOctal 将 fs.FileMode（含特殊权限位）格式化为 4 位八进制字符串。
func modeOctal(m fs.FileMode) string {
	bits := uint32(m.Perm())
	sp := specialBits(m)
	if sp&os.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if sp&os.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if sp&os.ModeSticky != 0 {
		bits |= 0o1000
	}
	return fmt.Sprintf("%04o", bits)
}

// errNotRegularFile 标识打开路径指向非普通文件（如 FIFO/设备节点/目录），供调用方用 errors.Is 判定。
var errNotRegularFile = errors.New("not a regular file")

// openRegularFile 使用 O_NONBLOCK 打开文件并验证 f.Stat() 为普通文件，防止 FIFO/设备节点阻塞读取。
func openRegularFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	finfo, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !finfo.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%w: %s (mode %s)", errNotRegularFile, path, finfo.Mode().String())
	}
	return f, nil
}

// sha256File 计算普通文件的 SHA-256 摘要并返回小写十六进制字符串。
func sha256File(path string) (string, error) {
	f, err := openRegularFile(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// printBinaryComparisonWithMeta 输出目标文件与暂存文件的大小及 SHA-256 对比信息。
func printBinaryComparisonWithMeta(dstFile, srcFile string, dstMeta, srcMeta *fileInspectMeta) {
	printHashInfoWithMeta("Destination", dstFile, dstMeta)
	printHashInfoWithMeta("Staged     ", srcFile, srcMeta)
}

// resolveLstatInfo 优先复用匹配路径的 fileInspectMeta.info，否则退回 os.Lstat。
func resolveLstatInfo(path string, meta *fileInspectMeta) (fs.FileInfo, error) {
	if meta != nil && meta.path == path && meta.info != nil {
		return meta.info, nil
	}
	return os.Lstat(path)
}

// resolveReadlinkTarget 优先复用匹配路径的缓存符号链接目标，否则退回 os.Readlink。
func resolveReadlinkTarget(path string, meta *fileInspectMeta) (string, error) {
	if meta != nil && meta.path == path {
		return meta.ensureReadlink()
	}
	return os.Readlink(path)
}

// resolveSHA256Hex 优先复用匹配路径的缓存 SHA-256 摘要，否则退回 sha256File。
func resolveSHA256Hex(path string, meta *fileInspectMeta) (string, error) {
	if meta != nil && meta.path == path {
		return meta.ensureSHA256()
	}
	return sha256File(path)
}

// printHashInfoWithMeta 打印单个条目的类型、大小与 SHA-256 信息，优先复用缓存元信息。
func printHashInfoWithMeta(label, path string, meta *fileInspectMeta) {
	fmt.Printf("%s (%s):\n", label, path)
	info, err := resolveLstatInfo(path, meta)
	if err != nil {
		fmt.Printf("  error  : %v\n", err)
		return
	}
	mode := info.Mode()
	if mode&os.ModeSymlink != 0 {
		target, terr := resolveReadlinkTarget(path, meta)
		if terr == nil {
			fmt.Printf("  type   : symlink -> %s\n", sanitizeText(target))
		}
		// 通过 openTargetRegularFile 原子打开目标普通文件并校验其 f.Stat()，避免先 Stat 再打开产生 TOCTOU 窗口。
		f, finfo, skipReason, oerr := openTargetRegularFile(path)
		if oerr != nil {
			if skipReason != "" {
				fmt.Printf("  %s\n", skipReason)
				return
			}
			fmt.Printf("  sha256 : error (%v)\n", oerr)
			return
		}
		defer f.Close()
		fmt.Printf("  size   : %d\n", finfo.Size())
		h := sha256.New()
		if _, cerr := io.Copy(h, f); cerr != nil {
			fmt.Printf("  sha256 : error (%v)\n", cerr)
		} else {
			fmt.Printf("  sha256 : %s\n", hex.EncodeToString(h.Sum(nil)))
		}
		return
	}
	if !mode.IsRegular() {
		fmt.Printf("  type   : special file (%s), content not read\n", mode.String())
		return
	}
	fmt.Printf("  size   : %d\n", info.Size())

	sum, herr := resolveSHA256Hex(path, meta)
	if herr != nil {
		fmt.Printf("  sha256 : error (%v)\n", herr)
	} else {
		fmt.Printf("  sha256 : %s\n", sum)
	}
}

// printPreviewWithPager 在分页器中展示新增条目的内容预览、符号链接目标或二进制摘要。
func printPreviewWithPager(path string, pager *linePager) {
	printPreviewWithPagerMeta(path, nil, pager)
}

// newBoundedScanner 构造配置统一基准缓冲与最大单行上限的 bufio.Scanner。
func newBoundedScanner(r io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, copyBufSize), 1024*1024)
	return scanner
}

// printPreviewWithPagerMeta 复用可选的 fileInspectMeta 展示新增条目预览，避免重复 Lstat / Readlink / SHA-256。
func printPreviewWithPagerMeta(path string, meta *fileInspectMeta, pager *linePager) {
	info, err := resolveLstatInfo(path, meta)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, terr := resolveReadlinkTarget(path, meta)
		if terr != nil {
			pager.Println(fmt.Sprintf("[Symlink] (unreadable target: %v)", terr))
			return
		}
		pager.Println(fmt.Sprintf("[Symlink] -> %s", sanitizeText(target)))
		return
	}
	isText := false
	if meta != nil && meta.path == path && meta.info != nil {
		isText = meta.ensureText()
	} else {
		isText = isPlainTextFileWithInfo(path, info)
	}
	if !isText {
		if info != nil && !info.Mode().IsRegular() {
			pager.Println(fmt.Sprintf("[Special file] mode %s, content not read", info.Mode().String()))
			return
		}
		sum, hashErr := resolveSHA256Hex(path, meta)
		size := int64(0)
		if info != nil {
			size = info.Size()
		}
		pager.Println("[Binary file]")
		pager.Println(fmt.Sprintf("  size   : %d", size))
		if hashErr != nil {
			pager.Println(fmt.Sprintf("  sha256 : error (%v)", hashErr))
		} else {
			pager.Println(fmt.Sprintf("  sha256 : %s", sum))
		}
		return
	}

	f, err := openRegularFile(path)
	if err != nil {
		pager.Println(fmt.Sprintf("  (preview unavailable: %v)", err))
		return
	}
	defer f.Close()

	scanner := newBoundedScanner(f)
	for scanner.Scan() {
		if pager.skipped {
			break
		}
		pager.Println(sanitizeText(scanner.Text()))
	}
	if err := scanner.Err(); err != nil {
		pager.Println(fmt.Sprintf("  (preview error: %v)", err))
	}
}

// isSameContentWithMeta 基于缓存的元信息快速判断两文件是否一致：
// - 符号链接比较缓存的 os.Readlink 目标字符串；
// - 大小不同或任一非普通文件直接返回 false；
// - 相同大小时统一计算/复用 SHA-256 摘要，避免为相同内容文件重复执行两次逐块读流。
func isSameContentWithMeta(srcMeta, dstMeta *fileInspectMeta) bool {
	srcLstat, dstLstat := srcMeta.info, dstMeta.info
	if srcLstat.Mode()&os.ModeSymlink != 0 || dstLstat.Mode()&os.ModeSymlink != 0 {
		if srcLstat.Mode()&os.ModeSymlink == 0 || dstLstat.Mode()&os.ModeSymlink == 0 {
			return false
		}
		t1, err1 := srcMeta.ensureReadlink()
		t2, err2 := dstMeta.ensureReadlink()
		return err1 == nil && err2 == nil && t1 == t2
	}

	if !srcLstat.Mode().IsRegular() || !dstLstat.Mode().IsRegular() || srcLstat.Size() != dstLstat.Size() {
		return false
	}

	srcHash, err1 := srcMeta.ensureSHA256()
	dstHash, err2 := dstMeta.ensureSHA256()
	return err1 == nil && err2 == nil && srcHash == dstHash
}

// showColorDiff 使用内置分页器展示两个文件的彩色 unified diff。
func showColorDiff(oldFile, newFile string, enablePager bool, session *termSession) {
	pager := newLinePager(enablePager, session)
	showColorDiffWithPager(oldFile, newFile, pager)
	pager.Flush()
}

// showColorDiffWithPager 调用经过安全校验的 diff 二进制生成 unified diff 并按行着色输出。
func showColorDiffWithPager(oldFile, newFile string, pager *linePager) {
	if diffBin == "" {
		fmt.Fprintf(os.Stderr, "Error running diff (%s vs %s): trusted diff binary unavailable\n", sanitizeText(oldFile), sanitizeText(newFile))
		return
	}
	cmd := exec.Command(diffBin, "-u", "--", oldFile, newFile)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error running diff (%s vs %s): %v\n", sanitizeText(oldFile), sanitizeText(newFile), err)
		return
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "Error running diff (%s vs %s): %v\n", sanitizeText(oldFile), sanitizeText(newFile), err)
		return
	}

	scanner := newBoundedScanner(stdout)
	for scanner.Scan() {
		if pager.skipped {
			break
		}
		line := sanitizeText(scanner.Text())
		switch {
		case strings.HasPrefix(line, "---"), strings.HasPrefix(line, "+++"):
			pager.Println(colorCyan + line + colorReset)
		case strings.HasPrefix(line, "-"):
			pager.Println(colorRed + line + colorReset)
		case strings.HasPrefix(line, "+"):
			pager.Println(colorGreen + line + colorReset)
		default:
			pager.Println(line)
		}
	}

	scanErr := scanner.Err()
	// 用户跳过预览或扫描中断时同样必须排空剩余输出，否则 diff 写满管道后阻塞，cmd.Wait 会永久挂起。
	if _, err := io.Copy(io.Discard, stdout); err != nil {
		fmt.Fprintf(os.Stderr, "Error draining diff output: %v\n", err)
	}
	if scanErr != nil {
		pager.Println(fmt.Sprintf("  (diff output truncated: %v)", scanErr))
	}
	// diff 发现差异时返回退出码 1，属于预期结果而非执行失败。
	if err := cmd.Wait(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			fmt.Fprintf(os.Stderr, "Error running diff (%s vs %s): %v\n", sanitizeText(oldFile), sanitizeText(newFile), err)
			if stderrBuf.Len() > 0 {
				pager.Println(sanitizeText(stderrBuf.String()))
			}
			return
		}
	}
	if stderrBuf.Len() > 0 {
		pager.Println(sanitizeText(stderrBuf.String()))
	}
}

// runSdiffMerge 在会话受控临时目录中创建临时输出文件，调用 sdiff -o 完成交互式合并。
func runSdiffMerge(oldFile, newFile string, session *termSession) (string, bool) {
	if sdiffBin == "" {
		fmt.Fprintf(os.Stderr, "  -> sdiff merge unavailable: trusted sdiff binary not found\n")
		return "", false
	}
	tmpDir, err := session.ensureMergeTmpDir()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  -> Error preparing merge temp directory: %v\n", err)
		return "", false
	}
	tmpFile, err := os.CreateTemp(tmpDir, "cfgmerge.merge.*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "  -> Error creating merge temp file: %v\n", err)
		return "", false
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Error closing merge temp file: %v\n", err)
		_ = os.Remove(tmpPath)
		return "", false
	}
	session.setPendingTmp(tmpPath)

	fmt.Println("Hint: sdiff side-by-side merge (l=keep left server file, r=use right staged file, eb=edit both)")
	cmd := exec.Command(sdiffBin, "-o", tmpPath, "--", oldFile, newFile)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			fmt.Fprintf(os.Stderr, "  -> sdiff merge failed: %v\n", err)
			session.cleanupPendingTmp()
			return "", false
		}
		fmt.Println("  -> Warning: sdiff exited with status 1; merge may be incomplete, review before install")
	}

	return tmpPath, true
}

// backupExistingEntry 将已存在的目标文件或符号链接备份到隔离备份目录中，并返回原有文件元数据。
// 备份元数据剥离 setuid/setgid/sticky 特权位，遵循最小权限原则避免特权位扩散。
func backupExistingEntry(dst, backupRoot string, dstLstat fs.FileInfo) (fileModeMeta, error) {
	bakPath, berr := resolveBackupPath(backupRoot, dst)
	if berr != nil {
		return fileModeMeta{}, berr
	}
	if err := ensureParentDir(backupRoot, filepath.Dir(bakPath), 0o700); err != nil {
		return fileModeMeta{}, err
	}
	if _, err := os.Lstat(bakPath); err == nil {
		return fileModeMeta{}, fmt.Errorf("backup already exists, refusing to overwrite: %s", bakPath)
	}
	if err := copyEntry(dst, bakPath, dstLstat); err != nil {
		return fileModeMeta{}, fmt.Errorf("backup failed: %w", err)
	}
	meta := metaFromStatInfo(dstLstat, true)
	fmt.Printf("  -> Original backed up to %s\n", bakPath)
	return meta, nil
}

// installFile 以默认选项（剥离特殊权限位，遵循最小权限）安装 src 至 dst。
func installFile(src, dst, destRoot, backupRoot string) error {
	return installFileWithOptions(src, dst, destRoot, backupRoot, true)
}

// installSymlinkEntry 安装符号链接条目；覆盖已有目标时先在同目录创建临时符号链接再原子 Rename，
// 避免直接 os.Symlink 报 EEXIST 或写穿原目标。
func installSymlinkEntry(src, dst string, exists bool) error {
	target, err := os.Readlink(src)
	if err != nil {
		return fmt.Errorf("read staged symlink: %w", err)
	}
	if exists {
		tmpLinkPath, terr := createTempSymlink(filepath.Dir(dst), target)
		if terr != nil {
			return terr
		}
		if err := os.Rename(tmpLinkPath, dst); err != nil {
			_ = os.Remove(tmpLinkPath)
			return fmt.Errorf("replace destination with symlink: %w", err)
		}
	} else if err := os.Symlink(target, dst); err != nil {
		return err
	}
	fmt.Printf("  -> Installed symlink: %s -> %s\n", dst, sanitizeText(target))
	return nil
}

// installRegularEntry 安装普通文件并处理目标权限/属主继承与状态提示：
// 当覆盖已有文件时，只有属主与权限位均成功还原才报告“已完整保留元数据”，否则明确提示部分降级。
func installRegularEntry(src, dst string, srcLstat fs.FileInfo, origMeta fileModeMeta, stripSpecialBits bool) error {
	if !srcLstat.Mode().IsRegular() {
		return fmt.Errorf("refusing to install special file (mode %s)", srcLstat.Mode().String())
	}

	// 覆盖已有文件时继承原文件的权限位（按需剥离特权位）；新建文件时使用暂存文件权限位并告警高风险写权限。
	finalMode := permBits(srcLstat.Mode(), stripSpecialBits)
	if origMeta.valid {
		finalMode = permBits(origMeta.mode, stripSpecialBits)
	} else if hasGroupOrWorldWritable(finalMode) {
		fmt.Fprintf(os.Stderr, "  -> Warning: installing group/world-writable file (mode %s) from staged: %s\n", modeOctal(finalMode), dst)
	}

	if err := copyRegularFile(src, dst, finalMode, srcLstat); err != nil {
		return err
	}

	if origMeta.valid {
		if applyOwnershipAndMode(dst, origMeta.uid, origMeta.gid, finalMode, "preserve ownership") {
			fmt.Printf("  -> Updated and preserved metadata (%s, %d:%d)\n", modeOctal(finalMode), origMeta.uid, origMeta.gid)
		} else {
			fmt.Printf("  -> Updated file content, but metadata restoration was incomplete (target mode %s, %d:%d)\n", modeOctal(finalMode), origMeta.uid, origMeta.gid)
		}
	} else {
		if os.Geteuid() == 0 {
			if err := os.Chown(dst, 0, 0); err != nil {
				fmt.Fprintf(os.Stderr, "  -> Warning: chown root:root failed: %v\n", err)
			}
		}
		fmt.Printf("  -> Installed new file: %s\n", dst)
	}
	return nil
}

// installFileWithOptions 先备份已有目标（若存在），再将暂存普通文件或符号链接安装到目标路径。
func installFileWithOptions(src, dst, destRoot, backupRoot string, stripSpecialBits bool) error {
	if err := ensureParentDir(destRoot, filepath.Dir(dst), 0o755); err != nil {
		return err
	}

	srcLstat, err := os.Lstat(src)
	if err != nil {
		return err
	}

	dstLstat, dstErr := os.Lstat(dst)
	exists := dstErr == nil

	var origMeta fileModeMeta
	if exists {
		origMeta, err = backupExistingEntry(dst, backupRoot, dstLstat)
		if err != nil {
			return err
		}
	}

	if srcLstat.Mode()&os.ModeSymlink != 0 {
		return installSymlinkEntry(src, dst, exists)
	}
	return installRegularEntry(src, dst, srcLstat, origMeta, stripSpecialBits)
}

// createTempSymlink 在指定目录生成随机后缀的临时符号链接，用于安全原子替换已有条目。
func createTempSymlink(dir, target string) (string, error) {
	for i := 0; i < 10; i++ {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", err
		}
		p := filepath.Join(dir, ".cfgmerge.link."+hex.EncodeToString(b[:]))
		if err := os.Symlink(target, p); err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", err
		}
		return p, nil
	}
	return "", fmt.Errorf("cannot create temp symlink in %s after 10 attempts", dir)
}

// openTargetRegularFile 打开符号链接或路径指向的目标文件，区分断链/非普通文件跳过原因与真实 I/O 错误。
func openTargetRegularFile(path string) (*os.File, fs.FileInfo, string, error) {
	f, err := openRegularFile(path)
	if err != nil {
		var pathErr *fs.PathError
		if errors.Is(err, fs.ErrNotExist) || (errors.As(err, &pathErr) && errors.Is(pathErr.Err, syscall.ENXIO)) {
			return nil, nil, "(symlink target is missing or unreadable)", err
		}
		if errors.Is(err, errNotRegularFile) {
			return nil, nil, "(symlink target is not a regular file, content not read)", err
		}
		return nil, nil, "", err
	}
	finfo, serr := f.Stat()
	if serr != nil {
		f.Close()
		return nil, nil, "", serr
	}
	return f, finfo, "", nil
}

// snapshotSymlinkTarget 以 O_CREATE|O_EXCL 独占创建快照文件并严格限制最大拷贝字节数；
// 通过 CopyN(maxSymlinkSnapBytes+1) 检测快照期间目标是否增长超出上限，防止静默截断。
// 快照统一使用受限权限 0600，防止直接继承符号链接目标的宽松权限或特权位。
func snapshotSymlinkTarget(src, snapPath string) error {
	in, finfo, skipReason, err := openTargetRegularFile(src)
	if err != nil {
		if skipReason != "" {
			return nil
		}
		return err
	}
	defer in.Close()
	if finfo.Size() > maxSymlinkSnapBytes {
		return fmt.Errorf("symlink target size %d exceeds snapshot limit %d bytes", finfo.Size(), maxSymlinkSnapBytes)
	}

	out, err := os.OpenFile(snapPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create snapshot %s: %w", snapPath, err)
	}
	// 多读取 1 字节用于判断快照写入过程中目标文件是否超出大小上限。
	written, err := io.CopyN(out, in, maxSymlinkSnapBytes+1)
	if err != nil && err != io.EOF {
		_ = out.Close()
		_ = os.Remove(snapPath)
		return fmt.Errorf("write snapshot %s: %w", snapPath, err)
	}
	if written > maxSymlinkSnapBytes {
		_ = out.Close()
		_ = os.Remove(snapPath)
		return fmt.Errorf("symlink target grew beyond snapshot limit %d bytes", maxSymlinkSnapBytes)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(snapPath)
		return fmt.Errorf("close snapshot %s: %w", snapPath, err)
	}
	return nil
}

// copyEntry 备份单个符号链接（并可选快照目标内容）或普通文件，剥离特权位后尽量保留属主与权限。
func copyEntry(src, dst string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		// 确定性快照名优先；若已被真实文件 x.content 的备份占用，则回退随机后缀避免冲突。
		snapPath := dst + ".content"
		snapErr := snapshotSymlinkTarget(src, snapPath)
		if errors.Is(snapErr, fs.ErrExist) {
			var b [4]byte
			if _, rerr := rand.Read(b[:]); rerr == nil {
				snapPath = dst + ".content." + hex.EncodeToString(b[:])
				snapErr = snapshotSymlinkTarget(src, snapPath)
			}
		}
		if snapErr != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: symlink target snapshot failed: %v\n", snapErr)
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to back up special file (mode %s)", info.Mode().String())
	}
	safePerm := permBits(info.Mode(), true)
	if err := copyRegularFile(src, dst, safePerm, info); err != nil {
		return err
	}
	if meta := metaFromStatInfo(info, true); meta.valid {
		_ = applyOwnershipAndMode(dst, meta.uid, meta.gid, safePerm, "preserve backup ownership")
	}
	return nil
}

// copyRegularFile 先在目标同目录创建临时文件并 fsync，最后 Rename 原子替换，防止半写文件暴露。
func copyRegularFile(src, dst string, mode fs.FileMode, expectSrc os.FileInfo) error {
	in, err := openRegularFile(src)
	if err != nil {
		return err
	}
	defer in.Close()

	if expectSrc != nil {
		finfo, err := in.Stat()
		if err != nil {
			return err
		}
		st1, ok1 := finfo.Sys().(*syscall.Stat_t)
		st2, ok2 := expectSrc.Sys().(*syscall.Stat_t)
		if ok1 && ok2 && (st1.Dev != st2.Dev || st1.Ino != st2.Ino || finfo.Size() != expectSrc.Size() || !finfo.ModTime().Equal(expectSrc.ModTime())) {
			return fmt.Errorf("%s: changed during operation, refusing to copy", src)
		}
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cfgmerge.tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	buf := make([]byte, copyBufSize)
	if _, err := io.CopyBuffer(tmp, in, buf); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpPath, dst)
}
