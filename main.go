package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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

// 颜色码仅在 stdout 为终端设备时启用，管道或重定向输出不带 ANSI 转义序列。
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
	colorReset = "\033[0m"
	colorRed = "\033[31m"
	colorGreen = "\033[32m"
	colorYellow = "\033[33m"
	colorCyan = "\033[36m"
}

const (
	textSampleSize      = 64 * 1024   // 每次抽样读取 64KB，提升大文件局部异常检测覆盖率
	fullTextCheckMax    = 1024 * 1024 // <= 1MB 的文件做完整字节与 UTF-8 校验
	largeTextStrideStep = 128 * 1024  // > 1MB 按 128KB 步长抽样扫描，平衡性能与遗漏风险
	defaultTermRows     = 24
	defaultTermCols     = 80
	maxInputLineLen     = 4096
	pagerSizeRefreshRow = 16 // 每输出 16 行刷新一次终端宽高，减少高频 ioctl 开销
)

// diffBin 与 sdiffBin 优先使用标准绝对路径，降低高权限运行时的 PATH 劫持面；
// 仅当标准路径不存在时回退 PATH 查找，并对命中结果执行 Lstat 拒链、属主与权限校验。
var (
	diffBin  = resolveToolBin("/usr/bin/diff", "diff")
	sdiffBin = resolveToolBin("/usr/bin/sdiff", "sdiff")
)

func resolveToolBin(absolute, name string) string {
	if info, err := os.Stat(absolute); err == nil && info.Mode().IsRegular() {
		return absolute
	}
	p, err := exec.LookPath(name)
	if err != nil {
		return absolute
	}
	// 使用 Lstat 避免符号链接伪装自身权限，同时校验非组/其他可写与可信属主
	linfo, lerr := os.Lstat(p)
	if lerr != nil {
		return absolute
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		fmt.Fprintf(os.Stderr, "Warning: refusing %s from PATH (%s): symlink binary not allowed\n", name, p)
		return absolute
	}
	if linfo.Mode().Perm()&0o022 != 0 {
		fmt.Fprintf(os.Stderr, "Warning: refusing %s from PATH (%s): group/world-writable binary, possible PATH hijack\n", name, p)
		return absolute
	}
	if st, ok := linfo.Sys().(*syscall.Stat_t); ok {
		euid := uint32(os.Geteuid())
		if st.Uid != 0 && st.Uid != euid {
			fmt.Fprintf(os.Stderr, "Warning: refusing %s from PATH (%s): untrusted owner uid %d\n", name, p, st.Uid)
			return absolute
		}
	}
	return p
}

// mergeSession 跟踪交互过程中尚未安装或清理的临时合并文件，确保中止、EOF 或取消时及时删除。
type mergeSession struct {
	pendingTmp string
}

func (m *mergeSession) set(path string) {
	if m == nil {
		return
	}
	if m.pendingTmp != "" && m.pendingTmp != path {
		_ = os.Remove(m.pendingTmp)
	}
	m.pendingTmp = path
}

func (m *mergeSession) detach() {
	if m != nil {
		m.pendingTmp = ""
	}
}

func (m *mergeSession) cleanup() {
	if m != nil && m.pendingTmp != "" {
		_ = os.Remove(m.pendingTmp)
		m.pendingTmp = ""
	}
}

func (m *mergeSession) abortWithMessage(msg string, code int) {
	m.cleanup()
	fmt.Println(msg)
	os.Exit(code)
}

func makeBackupRoot(destRoot string) string {
	ts := time.Now().Format("20060102_150405.000000000")
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err == nil {
		ts = ts + "-" + hex.EncodeToString(suffix[:])
	}
	return filepath.Join(destRoot, "var/backups/cfgmerge", ts)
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
// 防止终端转义注入与视觉顺序欺骗。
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

// ensureDirNoSymlink 仅对相对 baseDir 的子目录逐级创建并拒绝符号链接目录遍历；
// baseDir 自身允许外层路径存在系统符号链接（如 macOS 下的 /var）。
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

	cleanSub := filepath.Clean(subRel)
	if cleanSub == "." || cleanSub == "" {
		return nil
	}

	cur := cleanBase
	for _, part := range strings.Split(cleanSub, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		cinfo, cerr := os.Lstat(cur)
		if os.IsNotExist(cerr) {
			if mkErr := os.Mkdir(cur, perm); mkErr != nil {
				return mkErr
			}
			continue
		}
		if cerr != nil {
			return cerr
		}
		if cinfo.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse symlink directory: %s", cur)
		}
		if !cinfo.IsDir() {
			return fmt.Errorf("path component is not a directory: %s", cur)
		}
	}
	return nil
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

func runInstallAction(srcFile, dstFile, destRoot, backupRoot, verb string) {
	if err := installFile(srcFile, dstFile, destRoot, backupRoot); err != nil {
		fmt.Fprintf(os.Stderr, "  -> %s failed: %v\n", verb, err)
	}
}

// runPromptLoop 统一封装交互提示循环、通用跳过/退出分支以及非法输入提示，减少各分支重复代码。
func runPromptLoop(prompt, invalidMsg string, session *mergeSession, handleSpecific func(ans string) (promptResult, bool)) promptResult {
	for {
		ans := promptAction(prompt, session)
		lower := strings.ToLower(ans)
		if handleSpecific != nil {
			if res, handled := handleSpecific(lower); handled {
				return res
			}
		}
		switch lower {
		case "s", "":
			fmt.Println("  -> Skipped")
			return promptNextFile
		case "q":
			session.cleanup()
			fmt.Println("Aborted.")
			return promptAbort
		default:
			fmt.Println(invalidMsg)
		}
	}
}

func handleNewFilePrompt(srcFile, dstFile, destRoot, backupRoot string, session *mergeSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall new file  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, s, or q.",
		session,
		func(ans string) (promptResult, bool) {
			if ans == "i" {
				runInstallAction(srcFile, dstFile, destRoot, backupRoot, "Install")
				return promptNextFile, true
			}
			return promptContinue, false
		},
	)
}

func handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot string, dstMeta, srcMeta *fileInspectMeta, session *mergeSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall overwrite  [h]ash again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, h, s, or q.",
		session,
		func(ans string) (promptResult, bool) {
			switch ans {
			case "i":
				runInstallAction(srcFile, dstFile, destRoot, backupRoot, "Update")
				return promptNextFile, true
			case "h":
				// 复用已计算摘要，避免重复整文件读取，并继续停留在当前文件提示循环
				printBinaryComparisonWithMeta(dstFile, srcFile, dstMeta, srcMeta)
				return promptContinue, false
			default:
				return promptContinue, false
			}
		},
	)
}

func handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *mergeSession) promptResult {
	return runPromptLoop(
		"Action: [i]nstall overwrite  [m]erge (sdiff)  [d]iff again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, m, d, s, or q.",
		session,
		func(ans string) (promptResult, bool) {
			switch ans {
			case "i":
				runInstallAction(srcFile, dstFile, destRoot, backupRoot, "Update")
				return promptNextFile, true
			case "m":
				if mergedTmp, ok := runSdiffMerge(dstFile, srcFile, session); ok {
					fmt.Println("--- Merged Result Preview ---")
					showColorDiff(dstFile, mergedTmp, !dryRun, session)
					if strings.ToLower(promptAction("Install merged file? [y/n] > ", session)) == "y" {
						if err := installFile(mergedTmp, dstFile, destRoot, backupRoot); err != nil {
							fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
							fmt.Printf("  -> Merged file kept for retry (mode 0600): %s\n", mergedTmp)
							session.detach()
							return promptNextFile, true
						}
						session.cleanup()
						return promptNextFile, true
					}
					session.cleanup()
				}
				return promptContinue, false
			case "d":
				showColorDiff(dstFile, srcFile, !dryRun, session)
				return promptContinue, false
			default:
				return promptContinue, false
			}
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

// fileInspectMeta 缓存单次条目检查中的纯文本判定与 SHA-256 摘要，避免重复读取文件。
type fileInspectMeta struct {
	info      fs.FileInfo
	isText    bool
	sha256Hex string
	sha256Err error
	hasHash   bool
}

func (m *fileInspectMeta) ensureSHA256(path string) (string, error) {
	if m.hasHash {
		return m.sha256Hex, m.sha256Err
	}
	m.sha256Hex, m.sha256Err = sha256File(path)
	m.hasHash = true
	return m.sha256Hex, m.sha256Err
}

func processEntry(rel, stagedDir, destRoot, backupRoot string, dryRun bool, session *mergeSession) (changed bool, abort bool) {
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

	srcMeta := &fileInspectMeta{info: srcLstat, isText: isPlainTextFile(srcFile)}
	dstMeta := &fileInspectMeta{info: dstLstat, isText: isPlainTextFile(dstFile)}
	if isSameContentWithMeta(srcFile, dstFile, srcMeta, dstMeta) {
		return false, false
	}

	isBinary := !srcMeta.isText || !dstMeta.isText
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
	session := &mergeSession{}
	defer session.cleanup()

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

// Linux 下 termios ioctl 编号为 TCGETS(0x5401) / TCSETS(0x5402)，BSD/macOS 使用 syscall.TIOCGETA / TIOCSETA。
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
		if r == '\033' {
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

func waitForSpace(session *mergeSession) bool {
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

		// 注册信号监听，确保 SIGTERM/SIGINT 终止时也能恢复终端属性与清理临时文件
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		stopSig := make(chan struct{})
		go func() {
			select {
			case <-sigCh:
				restoreTermios(fd, &orig)
				session.cleanup()
				os.Exit(1)
			case <-stopSig:
			}
		}()
		defer func() {
			close(stopSig)
			signal.Stop(sigCh)
			restoreTermios(fd, &orig)
		}()
	}

	var buf [1]byte
	for {
		n, err := os.Stdin.Read(buf[:])
		if err != nil {
			if hasTermios {
				restoreTermios(fd, &orig)
			}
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
			if hasTermios {
				restoreTermios(fd, &orig)
			}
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
	session    *mergeSession
}

func newLinePager(enable bool, session *mergeSession) *linePager {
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
		fmt.Print("\r\033[K")
		p.linesShown = 0
		p.sinceCheck = 0 // 翻页后立即刷新一次最新窗口尺寸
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

func promptAction(prompt string, session *mergeSession) string {
	fmt.Print(prompt)
	ans, ok := readInputLine()
	if !ok {
		session.abortWithMessage("\nInput stream closed (EOF), aborting.", 1)
	}
	return ans
}

// validateTextSample 校验文本样本：拒绝 NUL 字节与异常控制字符，并对尾部被截断的多字节 UTF-8 回退后校验。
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
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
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

// specialBits 统一提取 setuid / setgid / sticky 特殊权限位，避免 permBits 与 modeOctal 重复映射。
func specialBits(m fs.FileMode) fs.FileMode {
	return m & (os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

func permBits(m fs.FileMode) fs.FileMode {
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

// openRegularFile 使用 O_NONBLOCK 打开文件并核验 f.Stat() 为普通文件，防止 FIFO/设备节点阻塞读取。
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
	if meta != nil {
		sum, herr = meta.ensureSHA256(path)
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
	if !isPlainTextFile(path) {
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
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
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

func isSameContentWithMeta(src, dst string, srcMeta, dstMeta *fileInspectMeta) bool {
	srcLstat, dstLstat := srcMeta.info, dstMeta.info
	if srcLstat.Mode()&os.ModeSymlink != 0 || dstLstat.Mode()&os.ModeSymlink != 0 {
		if srcLstat.Mode()&os.ModeSymlink == 0 || dstLstat.Mode()&os.ModeSymlink == 0 {
			return false
		}
		t1, err1 := os.Readlink(src)
		t2, err2 := os.Readlink(dst)
		return err1 == nil && err2 == nil && t1 == t2
	}

	if !srcLstat.Mode().IsRegular() || !dstLstat.Mode().IsRegular() || srcLstat.Size() != dstLstat.Size() {
		return false
	}

	if !srcMeta.isText || !dstMeta.isText {
		srcHash, err1 := srcMeta.ensureSHA256(src)
		dstHash, err2 := dstMeta.ensureSHA256(dst)
		return err1 == nil && err2 == nil && srcHash == dstHash
	}

	f1, err := openRegularFile(src)
	if err != nil {
		return false
	}
	defer f1.Close()
	f2, err := openRegularFile(dst)
	if err != nil {
		return false
	}
	defer f2.Close()

	b1 := make([]byte, 64*1024)
	b2 := make([]byte, 64*1024)
	for {
		n1, err1 := io.ReadFull(f1, b1)
		n2, err2 := io.ReadFull(f2, b2)
		if n1 != n2 || !bytes.Equal(b1[:n1], b2[:n2]) {
			return false
		}
		if err1 != nil || err2 != nil {
			eof1 := err1 == io.EOF || err1 == io.ErrUnexpectedEOF
			eof2 := err2 == io.EOF || err2 == io.ErrUnexpectedEOF
			return eof1 && eof2
		}
	}
}

func showColorDiff(oldFile, newFile string, enablePager bool, session *mergeSession) {
	pager := newLinePager(enablePager, session)
	showColorDiffWithPager(oldFile, newFile, pager)
	pager.Flush()
}

func showColorDiffWithPager(oldFile, newFile string, pager *linePager) {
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
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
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
	// diff 在检测到差异时通常返回退出码 1，属于正常“有差异”而非失败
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

func runSdiffMerge(oldFile, newFile string, session *mergeSession) (string, bool) {
	tmpFile, err := os.CreateTemp("", "cfgmerge.merge.*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "  -> Error creating merge temp file: %v\n", err)
		return "", false
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()
	session.set(tmpPath)

	fmt.Println("Hint: sdiff side-by-side merge (l=keep left server file, r=use right staged file, eb=edit both)")
	cmd := exec.Command(sdiffBin, "-o", tmpPath, "--", oldFile, newFile)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			fmt.Fprintf(os.Stderr, "  -> sdiff merge failed: %v\n", err)
			session.cleanup()
			return "", false
		}
	}

	return tmpPath, true
}

func backupExistingEntry(dst, backupRoot string, dstLstat fs.FileInfo) (uid int, gid int, mode fs.FileMode, hasRegularMeta bool, err error) {
	bakPath, berr := resolveBackupPath(backupRoot, dst)
	if berr != nil {
		return 0, 0, 0, false, berr
	}
	if err := ensureParentDir(backupRoot, filepath.Dir(bakPath), 0700); err != nil {
		return 0, 0, 0, false, err
	}
	if _, err := os.Lstat(bakPath); err == nil {
		return 0, 0, 0, false, fmt.Errorf("backup already exists, refusing to overwrite: %s", bakPath)
	}
	if err := copyEntry(dst, bakPath, dstLstat); err != nil {
		return 0, 0, 0, false, fmt.Errorf("backup failed: %w", err)
	}
	if dstLstat.Mode().IsRegular() {
		if stat, ok := dstLstat.Sys().(*syscall.Stat_t); ok {
			uid = int(stat.Uid)
			gid = int(stat.Gid)
			mode = permBits(dstLstat.Mode())
			hasRegularMeta = true
		}
	}
	fmt.Printf("  -> Original backed up to %s\n", bakPath)
	return uid, gid, mode, hasRegularMeta, nil
}

func installFile(src, dst, destRoot, backupRoot string) error {
	if err := ensureParentDir(destRoot, filepath.Dir(dst), 0755); err != nil {
		return err
	}

	srcLstat, err := os.Lstat(src)
	if err != nil {
		return err
	}

	dstLstat, dstErr := os.Lstat(dst)
	exists := dstErr == nil

	var origUID, origGID int
	var origMode fs.FileMode
	hasOrigMeta := false
	if exists {
		origUID, origGID, origMode, hasOrigMeta, err = backupExistingEntry(dst, backupRoot, dstLstat)
		if err != nil {
			return err
		}
	}

	if srcLstat.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return fmt.Errorf("read staged symlink: %w", err)
		}
		// 覆盖已有符号链接时先建临时符号链接再 Rename，避免直接 os.Symlink 报 EEXIST 或写穿目标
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

	finalMode := srcLstat.Mode().Perm()
	if hasOrigMeta {
		finalMode = origMode
	} else if finalMode&0o022 != 0 {
		fmt.Fprintf(os.Stderr, "  -> Warning: installing group/world-writable file (mode %s) from staged: %s\n", modeOctal(finalMode), dst)
	}

	if err := copyRegularFile(src, dst, finalMode, srcLstat); err != nil {
		return err
	}

	if hasOrigMeta {
		if err := os.Chown(dst, origUID, origGID); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to preserve ownership %d:%d: %v (permissions %s were preserved)\n", origUID, origGID, err, modeOctal(origMode))
		} else if err := os.Chmod(dst, finalMode); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to restore permission bits (%s): %v\n", modeOctal(origMode), err)
		} else {
			fmt.Printf("  -> Updated and preserved metadata (%s, %d:%d)\n", modeOctal(origMode), origUID, origGID)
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

// snapshotSymlinkTarget 以独占创建（O_CREATE|O_EXCL）写入符号链接目标内容快照，避免检查与创建之间的竞态。
func snapshotSymlinkTarget(src, snapPath string) error {
	in, err := openRegularFile(src)
	if err != nil {
		return nil
	}
	defer in.Close()

	finfo, err := in.Stat()
	if err != nil {
		return err
	}
	out, err := os.OpenFile(snapPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create snapshot %s: %w", snapPath, err)
	}
	if err := out.Chmod(finfo.Mode().Perm()); err != nil {
		_ = out.Close()
		_ = os.Remove(snapPath)
		return fmt.Errorf("set snapshot mode on %s: %w", snapPath, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(snapPath)
		return fmt.Errorf("write snapshot %s: %w", snapPath, err)
	}
	if err := out.Close(); err != nil {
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
	if err := copyRegularFile(src, dst, permBits(info.Mode()), info); err != nil {
		return err
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if err := os.Chown(dst, int(st.Uid), int(st.Gid)); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: backup ownership not preserved: %v\n", err)
		} else if err := os.Chmod(dst, permBits(info.Mode())); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: backup permission bits not restored: %v\n", err)
		}
	}
	return nil
}

// copyRegularFile 先在目标同目录写入临时文件并 fsync，最后 Rename 原子替换，防止半写文件暴露。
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
