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

var (
	Version   = "dev"
	Commit    = "none"
	BuildTime = "unknown"
)

// 终端 ANSI 颜色仅在标准输出为字符设备时启用，避免污染管道或重定向输出。
var (
	colorReset  string
	colorRed    string
	colorGreen  string
	colorYellow string
	colorCyan   string
)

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
	textSampleSize      = 64 * 1024   // 大文件单次抽样读取大小，平衡局部异常检测与内存占用
	fullTextCheckMax    = 1024 * 1024 // 小于等于 1MB 的文件执行完整字节与 UTF-8 校验
	largeTextStrideStep = 128 * 1024  // 超过 1MB 的文件按固定步长抽样扫描
	defaultTermRows     = 24
	defaultTermCols     = 80
	maxInputLineLen     = 4096
	pagerSizeRefreshRow = 16 // 每输出 16 行刷新一次终端尺寸，减少频繁 ioctl 系统调用
	copyBufSize         = 64 * 1024
	defaultBackupBase   = "/var/backups/cfgmerge" // 默认独立备份根目录，避免污染 destRoot 目标树
)

// maxSymlinkSnapBytes 限制符号链接目标快照的最大字节数，防止超大目标拖垮备份或耗尽磁盘。
var maxSymlinkSnapBytes int64 = 16 * 1024 * 1024

// diffBin 与 sdiffBin 在启动时完成安全校验；若未找到通过安全校验的可执行文件，则置为空字符串并明确报错。
var (
	diffBin  = resolveToolBin("/usr/bin/diff", "diff")
	sdiffBin = resolveToolBin("/usr/bin/sdiff", "sdiff")
)

func hasWorldWritable(mode fs.FileMode) bool {
	return mode.Perm()&0o002 != 0
}

func hasGroupOrWorldWritable(mode fs.FileMode) bool {
	return mode.Perm()&0o022 != 0
}

// verifyBinarySecurity 对外部可执行文件执行统一安全校验：
// 1. 必须是普通文件且禁止符号链接；
// 2. 禁止组可写或全局可写（绝对路径仅全局可写时允许告警后继续评估）；
// 3. 文件属主必须为 root (uid 0) 或当前有效用户 (euid)。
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

// termSession 统一管理终端 raw 模式恢复、信号处理与临时合并文件生命周期。
type termSession struct {
	mu          sync.Mutex
	pendingTmp  string
	allTemps    map[string]struct{}
	rawActive   bool
	rawFd       uintptr
	origTermios syscall.Termios
	restoreOnce sync.Once
	sigStopOnce sync.Once
	stopSigCh   chan struct{}
	doneSigCh   chan struct{}
}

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
			s.restoreTerminal()
			s.cleanupAll()
			os.Exit(1)
		case <-s.stopSigCh:
			signal.Stop(sigCh)
		}
	}()
	return s
}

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
}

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

func (s *termSession) disableRawInput() {
	if s == nil {
		return
	}
	s.restoreTerminal()
	s.mu.Lock()
	s.rawActive = false
	s.mu.Unlock()
}

func (s *termSession) restoreTerminal() {
	if s == nil {
		return
	}
	s.mu.Lock()
	active := s.rawActive
	fd := s.rawFd
	orig := s.origTermios
	s.mu.Unlock()
	if !active {
		return
	}
	s.restoreOnce.Do(func() {
		restoreTermios(fd, &orig)
	})
}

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

func (s *termSession) abortWithMessage(msg string, code int) {
	s.disableRawInput()
	s.cleanupAll()
	fmt.Println(msg)
	os.Exit(code)
}

// makeBackupRoot 生成隔离的备份子目录。
// 当 destRoot 为 "/" 时写入 defaultBackupBase；当 destRoot 为非根目录时，将 destRoot 路径映射
// 到独立的备份根目录（如 /var/backups/cfgmerge/runs/<timestamp>-<rand>/<mapped_dest>），
// 避免在 destRoot 内部创建备份目录污染目标树。
func makeBackupRoot(destRoot string) string {
	ts := time.Now().Format("20060102_150405.000000000")
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err == nil {
		ts = ts + "-" + hex.EncodeToString(suffix[:])
	}
	cleanedDest := filepath.Clean(destRoot)
	if cleanedDest == "/" || cleanedDest == "." {
		return filepath.Join(defaultBackupBase, ts)
	}
	relDest := strings.TrimPrefix(cleanedDest, string(filepath.Separator))
	if relDest == "" {
		return filepath.Join(defaultBackupBase, ts)
	}
	return filepath.Join(defaultBackupBase, "runs", ts, relDest)
}

func isOutsideRel(rel string) bool {
	return rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func validateRelPath(rel string) error {
	cleaned := filepath.Clean(rel)
	if cleaned == "." || filepath.IsAbs(cleaned) || isOutsideRel(cleaned) {
		return fmt.Errorf("invalid relative path %q: escapes staged root", rel)
	}
	return nil
}

// hasDangerousNameRune 识别控制字符与 Unicode 双向覆写字符（U+202A..U+202E、U+2066..U+2069），
// 防止终端转义注入与视觉顺序欺骗攻击。
func hasDangerousNameRune(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	return (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
}

func hasUnsafeFileName(name string) bool {
	for _, r := range name {
		if hasDangerousNameRune(r) {
			return true
		}
	}
	return false
}

// walkAndEnsureNoSymlink 逐级校验目录组件是否为目录且非符号链接；
// 当 createMissing 为 true 时在不存在的层级创建目录。
func walkAndEnsureNoSymlink(rootDir, subRel string, perm fs.FileMode, createMissing bool) error {
	cleanSub := filepath.Clean(subRel)
	if cleanSub == "." || cleanSub == "" {
		return nil
	}
	cur := filepath.Clean(rootDir)
	for _, part := range strings.Split(cleanSub, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		info, err := os.Lstat(cur)
		if os.IsNotExist(err) {
			if !createMissing {
				return nil
			}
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
	}
	return nil
}

// ensureDirNoSymlink 仅对相对 baseDir 的子目录逐级创建并拒绝符号链接遍历；
// baseDir 自身允许外层存在系统符号链接（如 macOS 下的 /var -> /private/var 或测试临时目录）。
func ensureDirNoSymlink(baseDir, subRel string, perm fs.FileMode) error {
	cleanBase := filepath.Clean(baseDir)
	info, err := os.Lstat(cleanBase)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
		if mkErr := os.MkdirAll(cleanBase, perm); mkErr != nil {
			return mkErr
		}
	} else if !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		return fmt.Errorf("base path is not a directory: %s", cleanBase)
	}
	return walkAndEnsureNoSymlink(cleanBase, subRel, perm, true)
}

func ensureParentDir(rootDir, targetParent string, perm fs.FileMode) error {
	cleanRoot := filepath.Clean(rootDir)
	cleanParent := filepath.Clean(targetParent)
	if rel, err := filepath.Rel(cleanRoot, cleanParent); err == nil && rel != "." && !isOutsideRel(rel) {
		return ensureDirNoSymlink(cleanRoot, rel, perm)
	}
	return ensureDirNoSymlink(cleanParent, ".", perm)
}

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
	promptContinue promptResult = iota
	promptNextFile
	promptAbort
)

// promptOption 定义交互提示中的动作选项，统一不同场景的交互循环与输入校验。
type promptOption struct {
	key     string
	handler func() (promptResult, bool)
}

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

func runInstallAction(srcFile, dstFile, destRoot, backupRoot, verb string, stripSpecialBits bool) {
	if err := installFileWithOptions(srcFile, dstFile, destRoot, backupRoot, stripSpecialBits); err != nil {
		fmt.Fprintf(os.Stderr, "  -> %s failed: %v\n", verb, err)
	}
}

func handleNewFilePrompt(srcFile, dstFile, destRoot, backupRoot string, session *termSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall new file  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, s, or q.",
		session,
		[]promptOption{
			{
				key: "i",
				handler: func() (promptResult, bool) {
					runInstallAction(srcFile, dstFile, destRoot, backupRoot, "Install", false)
					return promptNextFile, true
				},
			},
		},
	)
}

func handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot string, dstMeta, srcMeta *fileInspectMeta, session *termSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall overwrite  [h]ash again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, h, s, or q.",
		session,
		[]promptOption{
			{
				key: "i",
				handler: func() (promptResult, bool) {
					runInstallAction(srcFile, dstFile, destRoot, backupRoot, "Update", false)
					return promptNextFile, true
				},
			},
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

// handleMergeAction 执行交互式 sdiff 合并、预览合并结果，并在用户确认后安装合并产物。
// 合并产物默认剥离 setuid/setgid/sticky 特殊权限位，避免配置文件意外继承特权位。
func handleMergeAction(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *termSession) (promptResult, bool) {
	mergedTmp, ok := runSdiffMerge(dstFile, srcFile, session)
	if !ok {
		return promptContinue, false
	}
	fmt.Println("--- Merged Result Preview ---")
	showColorDiff(dstFile, mergedTmp, !dryRun, session)
	if strings.ToLower(promptAction("Install merged file? [y/n] > ", session)) != "y" {
		session.cleanupPendingTmp()
		return promptContinue, false
	}
	if err := installFileWithOptions(mergedTmp, dstFile, destRoot, backupRoot, true); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
		modeStr := "0600"
		if info, sErr := os.Stat(mergedTmp); sErr == nil {
			modeStr = modeOctal(info.Mode())
		}
		fmt.Printf("  -> Merged file kept for retry (mode %s): %s\n", modeStr, mergedTmp)
		session.detachPendingTmp()
		return promptNextFile, true
	}
	session.cleanupPendingTmp()
	return promptNextFile, true
}

func handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *termSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall overwrite  [m]erge (sdiff)  [d]iff again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, m, d, s, or q.",
		session,
		[]promptOption{
			{
				key: "i",
				handler: func() (promptResult, bool) {
					runInstallAction(srcFile, dstFile, destRoot, backupRoot, "Update", false)
					return promptNextFile, true
				},
			},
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

func validatePathNoUnsafeRunes(label, p string) error {
	if hasUnsafeFileName(p) {
		return fmt.Errorf("%s path contains control or unsafe characters: %q", label, p)
	}
	return nil
}

func parseCLIArgs() (stagedDir, destRoot string, dryRun bool) {
	var showVersion bool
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

	if err := validatePathNoUnsafeRunes("staged directory", stagedDir); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if err := validatePathNoUnsafeRunes("destination root", destRoot); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	info, err := os.Stat(stagedDir)
	if err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "Error: staged directory does not exist or is not a directory: %s\n", stagedDir)
		os.Exit(1)
	}
	if destInfo, derr := os.Stat(destRoot); derr != nil || !destInfo.IsDir() {
		fmt.Fprintf(os.Stderr, "Error: destination root does not exist or is not a directory: %s\n", destRoot)
		os.Exit(1)
	}
	return stagedDir, destRoot, dryRun
}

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

// fileInspectMeta 缓存单次条目对比时的元信息、文本检测结果与 SHA-256 摘要，
// 避免同一条目在分类、相同内容判定与后续展示阶段重复执行磁盘 I/O。
type fileInspectMeta struct {
	path      string
	info      fs.FileInfo
	isText    bool
	hasText   bool
	sha256Hex string
	sha256Err error
	hasHash   bool
}

func newFileInspectMeta(path string, info fs.FileInfo) *fileInspectMeta {
	return &fileInspectMeta{
		path: path,
		info: info,
	}
}

func (m *fileInspectMeta) ensureText() bool {
	if m.hasText {
		return m.isText
	}
	m.isText = isPlainTextFileWithInfo(m.path, m.info)
	m.hasText = true
	return m.isText
}

func (m *fileInspectMeta) ensureSHA256() (string, error) {
	if m.hasHash {
		return m.sha256Hex, m.sha256Err
	}
	m.sha256Hex, m.sha256Err = sha256File(m.path)
	m.hasHash = true
	return m.sha256Hex, m.sha256Err
}

func processEntry(rel, stagedDir, destRoot, backupRoot string, dryRun bool, session *termSession) (changed bool, abort bool) {
	srcFile := filepath.Join(stagedDir, rel)
	dstFile := filepath.Join(destRoot, rel)

	dstLstat, err := os.Lstat(dstFile)
	if os.IsNotExist(err) {
		pager := newLinePager(!dryRun, session)
		pager.Println("==================================================================")
		pager.Println(fmt.Sprintf("%s[NEW FILE]%s %s", colorGreen, colorReset, dstFile))
		pager.Println("------------------------------------------------------------------")
		printPreviewWithPager(srcFile, pager)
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
	pager.Println("==================================================================")
	pager.Println(fmt.Sprintf("%s[DIFF DETECTED]%s %s", colorYellow, colorReset, dstFile))
	pager.Println("------------------------------------------------------------------")
	showColorDiffWithPager(dstFile, srcFile, pager)
	pager.Flush()
	fmt.Println("------------------------------------------------------------------")

	if dryRun {
		fmt.Printf("%s[DRY-RUN] Content differs; pending merge or overwrite -> %s%s\n", colorCyan, dstFile, colorReset)
		return true, false
	}
	return true, handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot, dryRun, session) == promptAbort
}

func main() {
	initColors()
	stagedDir, destRoot, dryRun := parseCLIArgs()

	if dryRun {
		fmt.Printf("%s[DRY-RUN mode enabled: previewing changes only, no files will be modified]%s\n", colorCyan, colorReset)
	}

	backupRoot := makeBackupRoot(destRoot)
	session := newTermSession()
	defer session.close()

	relPaths, err := collectStagedFiles(stagedDir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error walking staged directory: %v\n", err)
		os.Exit(1)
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
		fmt.Printf("Done: scanned %d file(s), found %d change(s).\n", total, changed)
	}
}

type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func isCharDevice(f *os.File) bool {
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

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

// Linux 使用 TCGETS/TCSETS ioctl 编号，BSD/macOS 则使用 TIOCGETA/TIOCSETA。
func termiosIoctlGet() uintptr {
	if runtime.GOOS == "linux" {
		return 0x5401
	}
	return syscall.TIOCGETA
}

func termiosIoctlSet() uintptr {
	if runtime.GOOS == "linux" {
		return 0x5402
	}
	return syscall.TIOCSETA
}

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

func lineRows(s string, width int) int {
	if width <= 0 {
		width = defaultTermCols
	}
	// 快速路径：纯可打印 ASCII 且无控制/转义字符时，字节长度即终端列数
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
		restoreTermios(fd, &raw)
		session.enableRawInput(fd, orig)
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

func newLinePager(enable bool, session *termSession) *linePager {
	r, c := getTerminalSize()
	return &linePager{
		enabled: enable && isCharDevice(os.Stdout) && isCharDevice(os.Stdin),
		rows:    r,
		cols:    c,
		session: session,
	}
}

func (p *linePager) currentSize() (int, int) {
	if p.sinceCheck == 0 || p.sinceCheck >= pagerSizeRefreshRow {
		p.rows, p.cols = getTerminalSize()
		p.sinceCheck = 0
	}
	p.sinceCheck++
	return p.rows, p.cols
}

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

func (p *linePager) Flush() {
	if !p.enabled || p.skipped || !p.hasPending {
		p.hasPending = false
		return
	}
	p.emitLine(p.pending)
	p.hasPending = false
}

func readInputLine() (string, bool) {
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(buf)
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

func isPlainTextFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	return isPlainTextFileWithInfo(path, info)
}

// isPlainTextFileWithInfo 复用已获取的 Lstat 元信息判断文件是否为纯文本，避免重复 Lstat。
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

// specialBits 提取 setuid / setgid / sticky 特殊权限位。
func specialBits(m fs.FileMode) fs.FileMode {
	return m & (os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

func permBits(m fs.FileMode, stripSpecial bool) fs.FileMode {
	if stripSpecial {
		return m.Perm()
	}
	return m.Perm() | specialBits(m)
}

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
		return nil, fmt.Errorf("%s: not a regular file (mode %s)", path, finfo.Mode().String())
	}
	return f, nil
}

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

func printBinaryComparisonWithMeta(dstFile, srcFile string, dstMeta, srcMeta *fileInspectMeta) {
	printHashInfoWithMeta("Destination", dstFile, dstMeta)
	printHashInfoWithMeta("Staged     ", srcFile, srcMeta)
}

func printHashInfoWithMeta(label, path string, meta *fileInspectMeta) {
	fmt.Printf("%s (%s):\n", label, path)
	var info fs.FileInfo
	var err error
	if meta != nil && meta.info != nil {
		info, err = meta.info, nil
	} else {
		info, err = os.Lstat(path)
	}
	if err != nil {
		fmt.Printf("  error  : %v\n", err)
		return
	}
	mode := info.Mode()
	if mode&os.ModeSymlink != 0 {
		if target, terr := os.Readlink(path); terr == nil {
			fmt.Printf("  type   : symlink -> %s\n", sanitizeText(target))
		}
		sinfo, serr := os.Stat(path)
		if serr != nil {
			fmt.Printf("  (symlink target is missing or unreadable)\n")
			return
		}
		if !sinfo.Mode().IsRegular() {
			fmt.Printf("  (symlink target is not a regular file, content not read)\n")
			return
		}
		info = sinfo
	} else if !mode.IsRegular() {
		fmt.Printf("  type   : special file (%s), content not read\n", mode.String())
		return
	}
	fmt.Printf("  size   : %d\n", info.Size())

	var sum string
	var herr error
	if meta != nil && meta.path == path {
		sum, herr = meta.ensureSHA256()
	} else {
		sum, herr = sha256File(path)
	}
	if herr != nil {
		fmt.Printf("  sha256 : error (%v)\n", herr)
	} else {
		fmt.Printf("  sha256 : %s\n", sum)
	}
}

func printPreviewWithPager(path string, pager *linePager) {
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, terr := os.Readlink(path)
		if terr != nil {
			pager.Println(fmt.Sprintf("[Symlink] (unreadable target: %v)", terr))
			return
		}
		pager.Println(fmt.Sprintf("[Symlink] -> %s", sanitizeText(target)))
		return
	}
	if !isPlainTextFileWithInfo(path, info) {
		if info != nil && !info.Mode().IsRegular() {
			pager.Println(fmt.Sprintf("[Special file] mode %s, content not read", info.Mode().String()))
			return
		}
		sum, hashErr := sha256File(path)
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

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, copyBufSize), 1024*1024)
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
// - 符号链接比较链接目标字符串；
// - 大小不同或任一非普通文件直接返回 false；
// - 相同大小时统一计算/复用 SHA-256 摘要，避免为相同内容文件重复执行两次逐块读流。
func isSameContentWithMeta(srcMeta, dstMeta *fileInspectMeta) bool {
	srcLstat, dstLstat := srcMeta.info, dstMeta.info
	if srcLstat.Mode()&os.ModeSymlink != 0 || dstLstat.Mode()&os.ModeSymlink != 0 {
		if srcLstat.Mode()&os.ModeSymlink == 0 || dstLstat.Mode()&os.ModeSymlink == 0 {
			return false
		}
		t1, err1 := os.Readlink(srcMeta.path)
		t2, err2 := os.Readlink(dstMeta.path)
		return err1 == nil && err2 == nil && t1 == t2
	}

	if !srcLstat.Mode().IsRegular() || !dstLstat.Mode().IsRegular() || srcLstat.Size() != dstLstat.Size() {
		return false
	}

	srcHash, err1 := srcMeta.ensureSHA256()
	dstHash, err2 := dstMeta.ensureSHA256()
	return err1 == nil && err2 == nil && srcHash == dstHash
}

func showColorDiff(oldFile, newFile string, enablePager bool, session *termSession) {
	pager := newLinePager(enablePager, session)
	showColorDiffWithPager(oldFile, newFile, pager)
	pager.Flush()
}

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

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 0, copyBufSize), 1024*1024)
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

	if err := scanner.Err(); err != nil {
		pager.Println(fmt.Sprintf("  (diff output truncated: %v)", err))
		if _, err := io.Copy(io.Discard, stdout); err != nil {
			fmt.Fprintf(os.Stderr, "Error draining diff output: %v\n", err)
		}
	}
	// diff 发现差异时返回退出码 1，属于预期结果而非执行失败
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

func runSdiffMerge(oldFile, newFile string, session *termSession) (string, bool) {
	if sdiffBin == "" {
		fmt.Fprintf(os.Stderr, "  -> sdiff merge unavailable: trusted sdiff binary not found\n")
		return "", false
	}
	tmpFile, err := os.CreateTemp("", "cfgmerge.merge.*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "  -> Error creating merge temp file: %v\n", err)
		return "", false
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	session.setPendingTmp(tmpPath)

	fmt.Println("Hint: sdiff side-by-side merge (l=keep left server file, r=use right staged file, eb=edit both)")
	cmd := exec.Command(sdiffBin, "-o", tmpPath, "--", oldFile, newFile)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			fmt.Fprintf(os.Stderr, "  -> sdiff merge failed: %v\n", err)
			session.cleanupPendingTmp()
			return "", false
		}
	}

	return tmpPath, true
}

func backupExistingEntry(dst, backupRoot string, dstLstat fs.FileInfo) (fileModeMeta, error) {
	bakPath, berr := resolveBackupPath(backupRoot, dst)
	if berr != nil {
		return fileModeMeta{}, berr
	}
	if err := ensureParentDir(backupRoot, filepath.Dir(bakPath), 0700); err != nil {
		return fileModeMeta{}, err
	}
	if _, err := os.Lstat(bakPath); err == nil {
		return fileModeMeta{}, fmt.Errorf("backup already exists, refusing to overwrite: %s", bakPath)
	}
	if err := copyEntry(dst, bakPath, dstLstat); err != nil {
		return fileModeMeta{}, fmt.Errorf("backup failed: %w", err)
	}
	var meta fileModeMeta
	if dstLstat.Mode().IsRegular() {
		if stat, ok := dstLstat.Sys().(*syscall.Stat_t); ok {
			meta = fileModeMeta{
				uid:   int(stat.Uid),
				gid:   int(stat.Gid),
				mode:  permBits(dstLstat.Mode(), false),
				valid: true,
			}
		}
	}
	fmt.Printf("  -> Original backed up to %s\n", bakPath)
	return meta, nil
}

func installFile(src, dst, destRoot, backupRoot string) error {
	return installFileWithOptions(src, dst, destRoot, backupRoot, false)
}

func installFileWithOptions(src, dst, destRoot, backupRoot string, stripSpecialBits bool) error {
	if err := ensureParentDir(destRoot, filepath.Dir(dst), 0755); err != nil {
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
		target, err := os.Readlink(src)
		if err != nil {
			return fmt.Errorf("read staged symlink: %w", err)
		}
		// 覆盖已有条目时先创建临时符号链接再 Rename，避免直接 os.Symlink 报 EEXIST 或写穿目标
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

	if !srcLstat.Mode().IsRegular() {
		return fmt.Errorf("refusing to install special file (mode %s)", srcLstat.Mode().String())
	}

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
		if err := os.Chown(dst, origMeta.uid, origMeta.gid); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to preserve ownership %d:%d: %v (permissions %s were preserved)\n", origMeta.uid, origMeta.gid, err, modeOctal(finalMode))
		} else if err := os.Chmod(dst, finalMode); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to restore permission bits (%s): %v\n", modeOctal(finalMode), err)
		} else {
			fmt.Printf("  -> Updated and preserved metadata (%s, %d:%d)\n", modeOctal(finalMode), origMeta.uid, origMeta.gid)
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

// snapshotSymlinkTarget 以 O_CREATE|O_EXCL 独占创建快照文件并限制最大拷贝字节数；
// 快照统一使用受限权限 0600，防止直接继承符号链接目标的宽松权限或特权位。
// 若链接目标不存在（断链）或不是普通文件则跳过快照，遇其他 I/O 错误显式返回。
func snapshotSymlinkTarget(src, snapPath string) error {
	in, err := openRegularFile(src)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		var pathErr *fs.PathError
		if errors.As(err, &pathErr) && errors.Is(pathErr.Err, syscall.ENXIO) {
			return nil
		}
		if strings.Contains(err.Error(), "not a regular file") {
			return nil
		}
		return err
	}
	defer in.Close()

	finfo, err := in.Stat()
	if err != nil {
		return err
	}
	if finfo.Size() > maxSymlinkSnapBytes {
		return fmt.Errorf("symlink target size %d exceeds snapshot limit %d bytes", finfo.Size(), maxSymlinkSnapBytes)
	}

	out, err := os.OpenFile(snapPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create snapshot %s: %w", snapPath, err)
	}
	if _, err := io.CopyN(out, in, maxSymlinkSnapBytes); err != nil && err != io.EOF {
		_ = out.Close()
		_ = os.Remove(snapPath)
		return fmt.Errorf("write snapshot %s: %w", snapPath, err)
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(snapPath)
		return fmt.Errorf("close snapshot %s: %w", snapPath, err)
	}
	return nil
}

func copyEntry(src, dst string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		if err := snapshotSymlinkTarget(src, dst+".content"); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: symlink target snapshot failed: %v\n", err)
		}
		return nil
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to back up special file (mode %s)", info.Mode().String())
	}
	if err := copyRegularFile(src, dst, permBits(info.Mode(), false), info); err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(dst, int(st.Uid), int(st.Gid)); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: backup ownership not preserved: %v\n", err)
		} else if err := os.Chmod(dst, permBits(info.Mode(), false)); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: backup permission bits not restored: %v\n", err)
		}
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

	if _, err := io.Copy(tmp, in); err != nil {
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
