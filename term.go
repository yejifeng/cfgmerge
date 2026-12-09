package main

import (
	"fmt"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"unsafe"
)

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
	cleanupActiveTemps()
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

// 写盘过程中的临时文件（.cfgmerge.tmp.*、.cfgmerge.link.*、符号链接内容快照）
// 在创建时登记于此。信号中断经 abortWithMessage 直接 os.Exit，正常 defer 清理不会执行，
// 必须在退出前对登记路径统一清扫，避免半写文件遗留在目标/备份目录。
var (
	activeTempMu sync.Mutex
	activeTemps  = make(map[string]struct{})
)

// registerActiveTemp 登记一个待清理的临时文件路径。
func registerActiveTemp(path string) {
	if path == "" {
		return
	}
	activeTempMu.Lock()
	activeTemps[path] = struct{}{}
	activeTempMu.Unlock()
}

// unregisterActiveTemp 在临时文件被 Rename 或删除后注销登记。
func unregisterActiveTemp(path string) {
	activeTempMu.Lock()
	delete(activeTemps, path)
	activeTempMu.Unlock()
}

// cleanupActiveTemps 删除所有尚未注销的临时文件。
func cleanupActiveTemps() {
	activeTempMu.Lock()
	defer activeTempMu.Unlock()
	for p := range activeTemps {
		_ = os.Remove(p)
		delete(activeTemps, p)
	}
}

// abortWithMessage 使用 exitOnce 保证信号处理与输入中止路径并发触发时不会重入或乱序退出。
// 先执行终端恢复与临时文件清理，再将中止提示写入标准错误（stderr）并退出，
// 避免中止信息污染标准输出（stdout）或在重定向/管道场景下与正常输出混杂。
func (s *termSession) abortWithMessage(msg string, code int) {
	if s == nil {
		cleanupActiveTemps()
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(code)
	}
	s.exitOnce.Do(func() {
		s.disableRawInput()
		s.cleanupAll()
		cleanupActiveTemps()
		s.removeMergeTmpDirIfEmpty()
		// 中止/异常中断说明属于诊断与终止提示，统一输出到 stderr 以保持 stdout 整洁。
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(code)
	})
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
// 返回 true 表示用户选择跳过剩余预览。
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
