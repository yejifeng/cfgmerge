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

var errUserAborted = errors.New("aborted")

// 颜色码在检测到 stdout 为终端时才启用，管道/重定向输出不带 ANSI 转义
var (
	colorReset  string
	colorRed    string
	colorGreen  string
	colorYellow string
	colorCyan   string
)

func initColors() {
	info, err := os.Stdout.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice == 0 {
		return
	}
	colorReset = "\033[0m"
	colorRed = "\033[31m"
	colorGreen = "\033[32m"
	colorYellow = "\033[33m"
	colorCyan = "\033[36m"
}

const (
	textSampleSize      = 8192
	fullTextCheckMax    = 1024 * 1024 // <= 1MB 的文件做全量纯文本与 UTF-8 校验
	largeTextStrideStep = 128 * 1024  // > 1MB 文件按更密步长抽样并复核尾段，降低夹带二进制漏判风险
	defaultTermRows     = 24
	defaultTermCols     = 80
)

// diffBin/sdiffBin 优先使用绝对路径：本工具常以 root 运行，经 PATH 查找意味着
// PATH 中被植入同名程序即可随 root 权限执行。仅当标准位置缺失该工具时
// （NixOS、仅 brew 安装 diffutils 的环境）才回退按 PATH 查找。
// 测试通过覆盖变量注入假二进制。
var (
	diffBin  = resolveToolBin("/usr/bin/diff", "diff")
	sdiffBin = resolveToolBin("/usr/bin/sdiff", "sdiff")
)

func resolveToolBin(absolute, name string) string {
	if _, err := os.Stat(absolute); err == nil {
		return absolute
	}
	if p, err := exec.LookPath(name); err == nil {
		// PATH 回退本身是兼容性妥协，仍需防范 PATH 劫持：组/其他人可写的
		// 二进制意味着同目录低权用户可替换内容，告警后拒绝使用
		if st, serr := os.Stat(p); serr == nil && st.Mode().Perm()&0o022 != 0 {
			fmt.Fprintf(os.Stderr, "Warning: refusing %s from PATH (%s): group/world-writable binary, possible PATH hijack\n", name, p)
			return absolute
		}
		return p
	}
	return absolute
}

// mergeSession 封装交互过程中尚未安装/清理的 sdiff 合并临时文件生命周期，
// 替代包级全局变量；输入流关闭（EOF）强制退出或用户中止时清理，避免敏感配置滞留 /tmp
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
	if m == nil {
		return
	}
	m.pendingTmp = ""
}

func (m *mergeSession) cleanup() {
	if m != nil && m.pendingTmp != "" {
		_ = os.Remove(m.pendingTmp)
		m.pendingTmp = ""
	}
}

func makeBackupRoot(destRoot string) string {
	ts := time.Now().Format("20060102_150405.000000000")
	var suffix [4]byte
	if _, err := rand.Read(suffix[:]); err == nil {
		ts = ts + "-" + hex.EncodeToString(suffix[:])
	}
	return filepath.Join(destRoot, "var/backups/cfgmerge", ts)
}

func validateRelPath(rel string) error {
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || filepath.IsAbs(cleaned) ||
		strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return fmt.Errorf("invalid relative path %q: escapes staged root", rel)
	}
	return nil
}

// hasDangerousNameRune 检查文件名/目录名中是否存在控制字符或 Unicode 双向覆写控制字符，
// 防止终端控制序列注入与视觉欺骗（如 U+202A..U+202E、U+2066..U+2069）。
func hasDangerousNameRune(r rune) bool {
	if unicode.IsControl(r) {
		return true
	}
	switch {
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	default:
		return false
	}
}

func hasUnsafeFileName(name string) bool {
	for _, r := range name {
		if hasDangerousNameRune(r) {
			return true
		}
	}
	return false
}

// ensureDirNoSymlink 以 baseDir 为基准，仅对 subRel 路径组件逐级创建并检查是否含符号链接；
// baseDir 自身及更上层路径不作符号链接拦截（避免 macOS 下 /var 等外层符号链接误判）。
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
				if !os.IsExist(mkErr) {
					return mkErr
				}
				cinfo, cerr = os.Lstat(cur)
				if cerr != nil {
					return cerr
				}
			} else {
				continue
			}
		} else if cerr != nil {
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

// ensureParentDir 在 rootDir 为基准下确保 targetParent 目录存在且子组件不含符号链接；
// 若 targetParent 不在 rootDir 内部（如直接传入外部绝对路径），则以 targetParent 自身为基准检查。
func ensureParentDir(rootDir, targetParent string, perm fs.FileMode) error {
	cleanRoot := filepath.Clean(rootDir)
	cleanParent := filepath.Clean(targetParent)
	if rel, err := filepath.Rel(cleanRoot, cleanParent); err == nil &&
		rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return ensureDirNoSymlink(cleanRoot, rel, perm)
	}
	return ensureDirNoSymlink(cleanParent, ".", perm)
}

func resolveBackupPath(backupRoot, dst string) (string, error) {
	cleanRoot := filepath.Clean(backupRoot)
	cleanedDst := filepath.Clean(dst)
	if cleanedDst == "." || cleanedDst == ".." || strings.HasPrefix(cleanedDst, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid destination path for backup: %q", dst)
	}
	relDst := strings.TrimPrefix(cleanedDst, string(filepath.Separator))
	if relDst == "" || relDst == "." || relDst == ".." || strings.HasPrefix(relDst, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("invalid destination path for backup: %q", dst)
	}
	bakPath := filepath.Join(cleanRoot, relDst)
	relCheck, err := filepath.Rel(cleanRoot, bakPath)
	if err != nil || relCheck == "." || relCheck == ".." || strings.HasPrefix(relCheck, ".."+string(filepath.Separator)) {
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

func abortWithCleanup(session *mergeSession, msg string) promptResult {
	session.cleanup()
	if msg != "" {
		fmt.Println(msg)
	}
	return promptAbort
}

func handleNewFilePrompt(srcFile, dstFile, destRoot, backupRoot string, session *mergeSession) promptResult {
	for {
		ans, ok := promptAction("Action: [i]nstall new file  [s]kip  [q]uit > ", session)
		if !ok {
			return promptAbort
		}
		switch strings.ToLower(ans) {
		case "i":
			if err := installFile(srcFile, dstFile, destRoot, backupRoot); err != nil {
				fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
			}
			return promptNextFile
		case "s", "":
			fmt.Println("  -> Skipped")
			return promptNextFile
		case "q":
			return abortWithCleanup(session, "Aborted.")
		default:
			fmt.Println("Invalid input. Please enter i, s, or q.")
		}
	}
}

func handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot string, session *mergeSession) promptResult {
	for {
		ans, ok := promptAction("Action: [i]nstall overwrite  [h]ash again  [s]kip  [q]uit > ", session)
		if !ok {
			return promptAbort
		}
		switch strings.ToLower(ans) {
		case "i":
			if err := installFile(srcFile, dstFile, destRoot, backupRoot); err != nil {
				fmt.Fprintf(os.Stderr, "  -> Update failed: %v\n", err)
			}
			return promptNextFile
		case "h":
			printBinaryComparison(dstFile, srcFile)
		case "s", "":
			fmt.Println("  -> Skipped")
			return promptNextFile
		case "q":
			return abortWithCleanup(session, "Aborted.")
		default:
			fmt.Println("Invalid input. Please enter i, h, s, or q.")
		}
	}
}

func handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *mergeSession) promptResult {
	for {
		ans, ok := promptAction("Action: [i]nstall overwrite  [m]erge (sdiff)  [d]iff again  [s]kip  [q]uit > ", session)
		if !ok {
			return promptAbort
		}
		switch strings.ToLower(ans) {
		case "i":
			if err := installFile(srcFile, dstFile, destRoot, backupRoot); err != nil {
				fmt.Fprintf(os.Stderr, "  -> Update failed: %v\n", err)
			}
			return promptNextFile
		case "m":
			mergedTmp, ok := runSdiffMerge(dstFile, srcFile, session)
			if ok {
				fmt.Println("--- Merged Result Preview ---")
				if err := showColorDiffErr(dstFile, mergedTmp, !dryRun, session); errors.Is(err, errUserAborted) {
					return abortWithCleanup(session, "Aborted.")
				}
				confirm, ok := promptAction("Install merged file? [y/n] > ", session)
				if !ok {
					return promptAbort
				}
				if strings.ToLower(confirm) == "y" {
					// mergedTmp 全程保持 0600：安装权限由 installFile 经 copyRegularFile 设置，
					// 临时文件自身权限不影响结果，失败滞留 /tmp 时也不会被其他用户读取
					if err := installFile(mergedTmp, dstFile, destRoot, backupRoot); err != nil {
						fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
						fmt.Printf("  -> Merged file kept for retry (mode 0600): %s\n", mergedTmp)
						session.detach() // 文件按提示保留供重试，解除登记避免中止时误删
						return promptNextFile
					}
					session.cleanup()
					return promptNextFile
				}
			}
			if mergedTmp != "" {
				session.cleanup()
			}
		case "d":
			if err := showColorDiffErr(dstFile, srcFile, !dryRun, session); errors.Is(err, errUserAborted) {
				return abortWithCleanup(session, "Aborted.")
			}
		case "s", "":
			fmt.Println("  -> Skipped")
			return promptNextFile
		case "q":
			return abortWithCleanup(session, "Aborted.")
		default:
			fmt.Println("Invalid input. Please enter i, m, d, s, or q.")
		}
	}
}

func runCLI(args []string, dryRun bool) int {
	stagedDir := filepath.Clean(args[0])
	destRoot := "/"
	if len(args) >= 2 {
		destRoot = filepath.Clean(args[1])
	}

	if hasUnsafeFileName(filepath.Base(stagedDir)) {
		fmt.Fprintf(os.Stderr, "Error: staged directory name contains control or unsafe characters: %q\n", stagedDir)
		return 1
	}

	info, err := os.Stat(stagedDir)
	if err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "Error: staged directory does not exist or is not a directory: %s\n", stagedDir)
		return 1
	}

	if dryRun {
		fmt.Printf("%s[DRY-RUN mode enabled: previewing changes only, no files will be modified]%s\n", colorCyan, colorReset)
	}

	// 备份目录位于目标根目录下：默认 dest_root=/ 时即 /var/backups/cfgmerge，
	// 沙盒演练（自定义 dest_root）时备份留在沙盒内，避免非 root 写不进 /var/backups；
	// 纳秒精度 + 随机后缀避免同一时刻或时钟跳变导致备份覆盖
	backupRoot := makeBackupRoot(destRoot)
	session := &mergeSession{}
	defer session.cleanup()

	var relPaths []string
	err = filepath.WalkDir(stagedDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		// POSIX 文件名可含控制字符；staged 目录可能来自不可信来源，回显路径时
		// 控制字符可经 ANSI/OSC 序列操纵终端（与内容 sanitizeText 同类风险）。
		// 直接拒绝此类条目，同时保护回显、备份路径与安装路径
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
		fmt.Fprintf(os.Stderr, "Error walking staged directory: %v\n", err)
		return 1
	}

	sort.Strings(relPaths)
	total := len(relPaths)
	if total == 0 {
		fmt.Println("No files found in staged directory.")
		return 0
	}

	changed := 0

	for _, rel := range relPaths {
		srcFile := filepath.Join(stagedDir, rel)
		dstFile := filepath.Join(destRoot, rel)

		dstLstat, err := os.Lstat(dstFile)

		if os.IsNotExist(err) {
			changed++
			pager := newLinePager(!dryRun, session)
			pager.Println("==================================================================")
			pager.Println(fmt.Sprintf("%s[NEW FILE]%s %s", colorGreen, colorReset, dstFile))
			pager.Println("------------------------------------------------------------------")
			printPreviewWithPager(srcFile, pager)
			pager.Flush()
			fmt.Println("------------------------------------------------------------------")

			if dryRun {
				fmt.Printf("%s[DRY-RUN] Would install new file -> %s%s\n", colorCyan, dstFile, colorReset)
				continue
			}

			if res := handleNewFilePrompt(srcFile, dstFile, destRoot, backupRoot, session); res == promptAbort {
				return 1
			}
			continue
		} else if err != nil {
			fmt.Fprintf(os.Stderr, "Error inspecting destination (%s): %v\n", dstFile, err)
			continue
		}

		if isSameContent(srcFile, dstFile, dstLstat) {
			continue
		}

		isBinary := !isPlainTextFile(srcFile) || !isPlainTextFile(dstFile)

		changed++
		fmt.Println("==================================================================")
		if isBinary {
			fmt.Printf("%s[BINARY DIFF DETECTED]%s %s\n", colorYellow, colorReset, dstFile)
			fmt.Println("------------------------------------------------------------------")
			printBinaryComparison(dstFile, srcFile)
			fmt.Println("------------------------------------------------------------------")

			if dryRun {
				fmt.Printf("%s[DRY-RUN] Binary SHA256 differs; pending overwrite -> %s%s\n", colorCyan, dstFile, colorReset)
				continue
			}

			if res := handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot, session); res == promptAbort {
				return 1
			}
			continue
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
			continue
		}

		if res := handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot, dryRun, session); res == promptAbort {
			return 1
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
	return 0
}

func main() {
	initColors()

	var dryRun bool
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
		return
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

	os.Exit(runCLI(args, dryRun))
}

// ============================================================================
// 分屏输出（按空格显示下一屏，自适应终端宽度折行，无回滚、无上一页）
// ============================================================================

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

func getTerminalRows() int {
	rows, _ := getTerminalSize()
	return rows
}

func termiosIoctlGet() uintptr {
	if runtime.GOOS == "linux" {
		return 0x5401 // TCGETS
	}
	return syscall.TIOCGETA
}

func termiosIoctlSet() uintptr {
	if runtime.GOOS == "linux" {
		return 0x5402 // TCSETS
	}
	return syscall.TIOCSETA
}

// isWideRune 判断字符在终端中是否通常占 2 列显示宽度（CJK 全角等）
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

// lineRows 剔除 ANSI CSI 转义序列后，按终端真实列宽计算超长行折行占用的行数（至少 1 行）
func lineRows(s string, width int) int {
	if width <= 0 {
		width = defaultTermCols
	}
	col := 0
	inEsc := false
	inCSI := false
	for _, r := range s {
		if inCSI {
			// CSI 终止字节在 0x40..0x7E（如 'm'）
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

// waitForSpace 将 stdin 临时设为无缓冲单字符模式：
// 按空格翻页返回 (false, nil)；按 q/Q 退出当前文件预览返回 (true, nil)；
// 遇 EOF 或 Ctrl+C/Ctrl+D 返回 (true, errUserAborted)。
func waitForSpace(session *mergeSession) (bool, error) {
	fd := os.Stdin.Fd()
	var orig syscall.Termios
	if _, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, termiosIoctlGet(), uintptr(unsafe.Pointer(&orig)), 0, 0, 0); errno != 0 {
		var b [1]byte
		for {
			n, err := os.Stdin.Read(b[:])
			if err != nil {
				session.cleanup()
				fmt.Println("\nInput stream closed (EOF), aborting.")
				return true, errUserAborted
			}
			if n > 0 {
				switch b[0] {
				case ' ':
					return false, nil
				case 'q', 'Q':
					return true, nil
				}
			}
		}
	}

	raw := orig
	raw.Lflag &^= syscall.ECHO | syscall.ICANON
	raw.Cc[syscall.VMIN] = 1
	raw.Cc[syscall.VTIME] = 0
	_, _, _ = syscall.Syscall6(syscall.SYS_IOCTL, fd, termiosIoctlSet(), uintptr(unsafe.Pointer(&raw)), 0, 0, 0)
	defer func() {
		_, _, _ = syscall.Syscall6(syscall.SYS_IOCTL, fd, termiosIoctlSet(), uintptr(unsafe.Pointer(&orig)), 0, 0, 0)
	}()

	var buf [1]byte
	for {
		n, err := os.Stdin.Read(buf[:])
		if err != nil {
			_, _, _ = syscall.Syscall6(syscall.SYS_IOCTL, fd, termiosIoctlSet(), uintptr(unsafe.Pointer(&orig)), 0, 0, 0)
			session.cleanup()
			fmt.Println("\nInput stream closed (EOF), aborting.")
			return true, errUserAborted
		}
		if n == 0 {
			continue
		}
		switch buf[0] {
		case ' ':
			return false, nil
		case 'q', 'Q':
			return true, nil
		case 0x03, 0x04: // Ctrl+C / Ctrl+D
			_, _, _ = syscall.Syscall6(syscall.SYS_IOCTL, fd, termiosIoctlSet(), uintptr(unsafe.Pointer(&orig)), 0, 0, 0)
			session.cleanup()
			fmt.Println("\nAborted.")
			return true, errUserAborted
		}
	}
}

// linePager 自适应终端宽度与高度，按折行累计占用行数，满一屏且仍有后续行时等待空格翻页
type linePager struct {
	enabled    bool
	skipped    bool
	aborted    bool
	linesShown int
	pending    string
	hasPending bool
	session    *mergeSession
}

func newLinePager(enable bool, session *mergeSession) *linePager {
	return &linePager{
		enabled: enable && isCharDevice(os.Stdout) && isCharDevice(os.Stdin),
		session: session,
	}
}

func (p *linePager) emitLine(line string) {
	if p.skipped || p.aborted {
		return
	}
	rows, cols := getTerminalSize()
	pageSize := rows - 1
	if pageSize < 5 {
		pageSize = 5
	}
	need := lineRows(line, cols)
	if p.linesShown > 0 && p.linesShown+need > pageSize {
		fmt.Printf("%s-- More -- (Press SPACE for next page, q to skip preview)%s", colorCyan, colorReset)
		quitPreview, err := waitForSpace(p.session)
		fmt.Print("\r\033[K")
		p.linesShown = 0
		if err != nil {
			p.aborted = true
			p.skipped = true
			return
		}
		if quitPreview {
			p.skipped = true
			return
		}
	}
	fmt.Println(line)
	p.linesShown += need
}

func (p *linePager) Println(line string) {
	if p.skipped || p.aborted {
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
	if !p.enabled || p.skipped || p.aborted || !p.hasPending {
		p.hasPending = false
		return
	}
	p.emitLine(p.pending)
	p.hasPending = false
}

// maxInputLineLen 限制交互输入行长，防止非交互误用（stdin 接无换行大流）时内存无限增长
const maxInputLineLen = 4096

func readInputLine() (string, bool) {
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := os.Stdin.Read(buf)
		if n > 0 {
			if buf[0] == '\n' {
				return strings.TrimSpace(string(line)), true
			}
			// 超长输入截断后不会匹配任何合法选项，走 Invalid input 分支
			if len(line) < maxInputLineLen {
				line = append(line, buf[0])
			}
		}
		if err != nil {
			if len(line) == 0 {
				return "", false // EOF 或读错误且无内容
			}
			return strings.TrimSpace(string(line)), true
		}
	}
}

// promptAction 打印提示并读取一行；输入流关闭（EOF）时清理并通知上层中止
func promptAction(prompt string, session *mergeSession) (string, bool) {
	fmt.Print(prompt)
	ans, ok := readInputLine()
	if !ok {
		session.cleanup()
		fmt.Println("\nInput stream closed (EOF), aborting.")
		return "", false
	}
	return ans, true
}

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

func isPlainTextFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false
	}

	// 空文件视为纯文本
	if info.Size() == 0 {
		return true
	}

	f, err := openRegularFile(path)
	if err != nil {
		return false
	}
	defer f.Close()

	// 中小文件直接读取全量校验，避免仅看头部导致尾部夹带二进制字节被误放行
	if info.Size() <= fullTextCheckMax {
		data, err := io.ReadAll(f)
		if err != nil {
			return false
		}
		return validateTextSample(data, true)
	}

	// 超大文件先校验头部采样，再按较密步长抽样复核后续区段，最后覆盖末尾区段
	headBuf := make([]byte, textSampleSize)
	n, err := io.ReadFull(f, headBuf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false
	}
	if !validateTextSample(headBuf[:n], true) {
		return false
	}

	sampleBuf := make([]byte, textSampleSize)
	for offset := int64(largeTextStrideStep); offset < info.Size(); offset += int64(largeTextStrideStep) {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return false
		}
		sn, serr := io.ReadFull(f, sampleBuf)
		if serr != nil && serr != io.EOF && serr != io.ErrUnexpectedEOF {
			return false
		}
		if !validateTextSample(sampleBuf[:sn], false) {
			return false
		}
	}

	tailOffset := info.Size() - int64(textSampleSize)
	if tailOffset > 0 {
		if _, err := f.Seek(tailOffset, io.SeekStart); err != nil {
			return false
		}
		tn, terr := io.ReadFull(f, sampleBuf)
		if terr != nil && terr != io.EOF && terr != io.ErrUnexpectedEOF {
			return false
		}
		if !validateTextSample(sampleBuf[:tn], false) {
			return false
		}
	}

	return true
}

// sanitizeText 把控制字符渲染成可见转义（保留 \t 与 \n），
// 防止 staged 文件内容通过 ANSI/OSC 序列（清屏、OSC 52 剪贴板窃取等）操纵终端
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
		// 允许 \t (0x09), \n (0x0A), \f (0x0C), \r (0x0D)
		// 拒绝 0x00..0x08、0x0B、0x0E..0x1F
		if b < 0x20 && b != '\t' && b != '\n' && b != '\f' && b != '\r' {
			return true
		}
	}
	return false
}

// permBits 返回包含 setuid/setgid/sticky 的完整权限位，用于 chmod 与备份
func permBits(m fs.FileMode) fs.FileMode {
	return m.Perm() | m&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky)
}

// modeOctal 把 os.FileMode 转成传统 4 位八进制权限表示（含特殊位，如 4755）
func modeOctal(m fs.FileMode) string {
	bits := uint32(m.Perm())
	if m&os.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if m&os.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if m&os.ModeSticky != 0 {
		bits |= 0o1000
	}
	return fmt.Sprintf("%04o", bits)
}

// openRegularFile 以 O_NONBLOCK 打开文件，并用 fstat 复核 fd 本身仍是普通文件。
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

func printBinaryComparison(dstFile, srcFile string) {
	printHashInfo("Destination", dstFile)
	printHashInfo("Staged     ", srcFile)
}

// printHashInfo 用 Lstat 语义展示单个文件：符号链接会注明指向并展示目标内容摘要，
// 目录/FIFO/设备等特殊文件只标注类型、不读取内容（避免阻塞在无写者的 FIFO 上）
func printHashInfo(label, path string) {
	fmt.Printf("%s (%s):\n", label, path)
	info, err := os.Lstat(path)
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
	if sum, herr := sha256File(path); herr != nil {
		fmt.Printf("  sha256 : error (%v)\n", herr)
	} else {
		fmt.Printf("  sha256 : %s\n", sum)
	}
}

func printPreview(path string, enablePager bool) {
	pager := newLinePager(enablePager, nil)
	printPreviewWithPager(path, pager)
	pager.Flush()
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

	// 单行上限放宽到 1MB，避免压缩 JSON/base64 等超长行让预览静默输出为空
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

func isSameContent(src, dst string, dstLstat fs.FileInfo) bool {
	srcLstat, err := os.Lstat(src)
	if err != nil {
		return false
	}
	if srcLstat.Mode()&os.ModeSymlink != 0 || dstLstat.Mode()&os.ModeSymlink != 0 {
		if srcLstat.Mode()&os.ModeSymlink == 0 || dstLstat.Mode()&os.ModeSymlink == 0 {
			return false
		}
		t1, err1 := os.Readlink(src)
		t2, err2 := os.Readlink(dst)
		if err1 != nil || err2 != nil {
			return false
		}
		return t1 == t2
	}

	if !srcLstat.Mode().IsRegular() || !dstLstat.Mode().IsRegular() {
		return false
	}

	if !isPlainTextFile(src) || !isPlainTextFile(dst) {
		if srcLstat.Size() != dstLstat.Size() {
			return false
		}
		srcHash, err1 := sha256File(src)
		dstHash, err2 := sha256File(dst)
		if err1 != nil || err2 != nil {
			return false
		}
		return srcHash == dstHash
	}

	if srcLstat.Size() != dstLstat.Size() {
		return false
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
	_ = showColorDiffErr(oldFile, newFile, enablePager, session)
}

func showColorDiffErr(oldFile, newFile string, enablePager bool, session *mergeSession) error {
	pager := newLinePager(enablePager, session)
	showColorDiffWithPager(oldFile, newFile, pager)
	pager.Flush()
	if pager.aborted {
		return errUserAborted
	}
	return nil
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
	if session != nil {
		session.set(tmpPath)
	}

	fmt.Println("Hint: sdiff side-by-side merge (l=keep left server file, r=use right staged file, eb=edit both)")
	cmd := exec.Command(sdiffBin, "-o", tmpPath, "--", oldFile, newFile)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			fmt.Fprintf(os.Stderr, "  -> sdiff merge failed: %v\n", err)
			if session != nil {
				session.cleanup()
			} else {
				_ = os.Remove(tmpPath)
			}
			return "", false
		}
	}

	return tmpPath, true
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
		bakPath, berr := resolveBackupPath(backupRoot, dst)
		if berr != nil {
			return berr
		}
		if err := ensureParentDir(backupRoot, filepath.Dir(bakPath), 0700); err != nil {
			return err
		}
		if _, err := os.Lstat(bakPath); err == nil {
			return fmt.Errorf("backup already exists, refusing to overwrite: %s", bakPath)
		}
		if err := copyEntry(dst, bakPath, dstLstat); err != nil {
			return fmt.Errorf("backup failed: %w", err)
		}

		if dstLstat.Mode().IsRegular() {
			if stat, ok := dstLstat.Sys().(*syscall.Stat_t); ok {
				origUID = int(stat.Uid)
				origGID = int(stat.Gid)
				origMode = permBits(dstLstat.Mode())
				hasOrigMeta = true
			}
		}
		fmt.Printf("  -> Original backed up to %s\n", bakPath)
	}

	if srcLstat.Mode()&os.ModeSymlink != 0 {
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

func copyEntry(src, dst string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		// 若源链接在读取后被替换，不将新指向的内容写入快照
		curTarget, cerr := os.Readlink(src)
		if cerr != nil || curTarget != target {
			return nil
		}
		in, err := openRegularFile(src)
		if err != nil {
			return nil
		}
		defer in.Close()
		finfo, err := in.Stat()
		if err != nil {
			return nil
		}
		snapPath := dst + ".content"
		if _, err := os.Lstat(snapPath); err == nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: snapshot path already exists, skipping: %s\n", snapPath)
			return nil
		}
		out, err := os.OpenFile(snapPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to snapshot symlink target content: %v\n", err)
			return nil
		}
		if err := out.Chmod(permBits(finfo.Mode())); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to set snapshot permission: %v\n", err)
		}
		if _, err := io.Copy(out, in); err != nil {
			out.Close()
			_ = os.Remove(snapPath)
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to snapshot symlink target content: %v\n", err)
			return nil
		}
		if err := out.Close(); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to snapshot symlink target content: %v\n", err)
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
		if ok1 && ok2 && (st1.Dev != st2.Dev || st1.Ino != st2.Ino || finfo.Size() != expectSrc.Size()) {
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
