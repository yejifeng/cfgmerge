package main

import (
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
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
	maxHashFileBytes    = 512 * 1024 * 1024       // 单文件全量 SHA-256 上限；超限时拒绝哈希，由调用方降级为差异处理，防止巨型文件长时间阻塞 IO
	defaultBackupBase   = "/var/backups/cfgmerge" // 默认独立备份根目录，避免污染 destRoot 目标树
)

// fatal 向标准错误输出格式化错误并以退出码 1 终止进程。
func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format, args...)
	os.Exit(1)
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
			case ".git", ".svn", ".hg", "CVS":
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

// processEntry 对比单个相对路径在 stagedDir 与 destRoot 中的状态，完成预览与交互处理。
// 返回 changed 表示条目存在差异，abort 表示用户选择终止整个会话。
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
		return true, handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot, session) == promptAbort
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
