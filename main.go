package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

var (
	Version   = "dev"
	Commit    = "none"
	BuildTime = "unknown"
)

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorCyan   = "\033[36m"
)

const textSampleSize = 8192

func main() {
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

	stagedDir := filepath.Clean(args[0])
	destRoot := "/"
	if len(args) >= 2 {
		destRoot = filepath.Clean(args[1])
	}

	info, err := os.Stat(stagedDir)
	if err != nil || !info.IsDir() {
		fmt.Fprintf(os.Stderr, "Error: staged directory does not exist or is not a directory: %s\n", stagedDir)
		os.Exit(1)
	}

	if dryRun {
		fmt.Printf("%s[DRY-RUN mode enabled: previewing changes only, no files will be modified]%s\n", colorCyan, colorReset)
	}

	// 备份目录位于目标根目录下：默认 dest_root=/ 时即 /var/backups/cfgmerge，
	// 沙盒演练（自定义 dest_root）时备份留在沙盒内，避免非 root 写不进 /var/backups
	backupRoot := filepath.Join(destRoot, "var/backups/cfgmerge", time.Now().Format("20060102_150405"))

	var relPaths []string
	err = filepath.WalkDir(stagedDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() && name == ".git" {
			return filepath.SkipDir
		}
		if name == ".DS_Store" || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(stagedDir, path)
		if err != nil {
			return err
		}
		relPaths = append(relPaths, rel)
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error walking staged directory: %v\n", err)
		os.Exit(1)
	}

	sort.Strings(relPaths)
	total := len(relPaths)
	if total == 0 {
		fmt.Println("No files found in staged directory.")
		return
	}

	reader := bufio.NewReader(os.Stdin)
	changed := 0

	for _, rel := range relPaths {
		srcFile := filepath.Join(stagedDir, rel)
		dstFile := filepath.Join(destRoot, rel)
		isBinary := !isPlainTextFile(srcFile) || !isPlainTextFile(dstFile)

		dstLstat, err := os.Lstat(dstFile)

		if os.IsNotExist(err) {
			changed++
			fmt.Println("==================================================================")
			fmt.Printf("%s[NEW FILE]%s %s\n", colorGreen, colorReset, dstFile)
			fmt.Println("------------------------------------------------------------------")
			printPreview(srcFile, 20)
			fmt.Println("------------------------------------------------------------------")

			if dryRun {
				fmt.Printf("%s[DRY-RUN] Would install new file -> %s%s\n", colorCyan, dstFile, colorReset)
				continue
			}

			for {
				fmt.Print("Action: [i]nstall new file  [s]kip  [q]uit > ")
				ans := readInput(reader)
				switch strings.ToLower(ans) {
				case "i":
					if err := installFile(srcFile, dstFile, backupRoot); err != nil {
						fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
					}
					goto nextFile
				case "s", "":
					fmt.Println("  -> Skipped")
					goto nextFile
				case "q":
					fmt.Println("Aborted.")
					return
				default:
					fmt.Println("Invalid input. Please enter i, s, or q.")
				}
			}
		} else if err != nil {
			fmt.Fprintf(os.Stderr, "Error inspecting destination (%s): %v\n", dstFile, err)
			continue
		}

		if isSameContent(srcFile, dstFile, dstLstat) {
			continue
		}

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

			for {
				fmt.Print("Action: [i]nstall overwrite  [h]ash again  [s]kip  [q]uit > ")
				ans := readInput(reader)
				switch strings.ToLower(ans) {
				case "i":
					if err := installFile(srcFile, dstFile, backupRoot); err != nil {
						fmt.Fprintf(os.Stderr, "  -> Update failed: %v\n", err)
					}
					goto nextFile
				case "h":
					printBinaryComparison(dstFile, srcFile)
				case "s", "":
					fmt.Println("  -> Skipped")
					goto nextFile
				case "q":
					fmt.Println("Aborted.")
					return
				default:
					fmt.Println("Invalid input. Please enter i, h, s, or q.")
				}
			}
		}

		fmt.Printf("%s[DIFF DETECTED]%s %s\n", colorYellow, colorReset, dstFile)
		fmt.Println("------------------------------------------------------------------")
		showColorDiff(dstFile, srcFile)
		fmt.Println("------------------------------------------------------------------")

		if dryRun {
			fmt.Printf("%s[DRY-RUN] Content differs; pending merge or overwrite -> %s%s\n", colorCyan, dstFile, colorReset)
			continue
		}

		for {
			fmt.Print("Action: [i]nstall overwrite  [m]erge (sdiff)  [d]iff again  [s]kip  [q]uit > ")
			ans := readInput(reader)
			switch strings.ToLower(ans) {
			case "i":
				if err := installFile(srcFile, dstFile, backupRoot); err != nil {
					fmt.Fprintf(os.Stderr, "  -> Update failed: %v\n", err)
				}
				goto nextFile
			case "m":
				mergedTmp, ok := runSdiffMerge(dstFile, srcFile)
				if ok {
					fmt.Println("--- Merged Result Preview ---")
					showColorDiff(dstFile, mergedTmp)
					fmt.Print("Install merged file? [y/n] > ")
					confirm := strings.ToLower(readInput(reader))
					if confirm == "y" {
						if err := installFile(mergedTmp, dstFile, backupRoot); err != nil {
							fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
						}
						os.Remove(mergedTmp)
						goto nextFile
					}
				}
				if mergedTmp != "" {
					os.Remove(mergedTmp)
				}
			case "d":
				showColorDiff(dstFile, srcFile)
			case "s", "":
				fmt.Println("  -> Skipped")
				goto nextFile
			case "q":
				fmt.Println("Aborted.")
				return
			default:
				fmt.Println("Invalid input. Please enter i, m, d, s, or q.")
			}
		}
	nextFile:
	}

	fmt.Println("==================================================================")
	if dryRun {
		fmt.Printf("%s[DRY-RUN COMPLETE]%s Scanned %d file(s), found %d new or modified item(s) (no changes applied).\n", colorCyan, colorReset, total, changed)
	} else if changed == 0 {
		fmt.Printf("Check complete: scanned %d file(s), all match destination.\n", total)
	} else {
		fmt.Printf("Done: scanned %d file(s), processed %d change(s).\n", total, changed)
	}
}

func readInput(r *bufio.Reader) string {
	line, _ := r.ReadString('\n')
	return strings.TrimSpace(line)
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

	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	buf := make([]byte, textSampleSize)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return false
	}
	sample := buf[:n]

	// 跳过 UTF-8 BOM（EF BB BF）
	if bytes.HasPrefix(sample, []byte{0xEF, 0xBB, 0xBF}) {
		sample = sample[3:]
	}

	// 出现 NUL 字节通常意味着二进制文件
	if bytes.IndexByte(sample, 0x00) != -1 {
		return false
	}

	// 常见纯文本 / XML / 配置后缀：只要不含 NUL 且没有过多异常控制字节，就按文本处理
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".xml", ".svg", ".html", ".htm", ".xhtml", ".plist",
		".json", ".jsonl", ".yaml", ".yml", ".toml",
		".ini", ".conf", ".cfg", ".properties", ".env",
		".txt", ".md", ".rst", ".csv", ".tsv", ".log",
		".sh", ".bash", ".zsh", ".fish", ".ps1", ".bat", ".cmd":
		return !hasAbnormalControlChars(sample)
	}

	// 其他文件：检查 UTF-8 有效性（截断末尾不完整的 UTF-8 字符）
	checkSlice := sample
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

func hasAbnormalControlChars(data []byte) bool {
	for _, b := range data {
		// 允许 \t (0x09), \n (0x0A), \f (0x0C), \r (0x0D)
		// 拒绝 0x00..0x08、0x0B、0x0E..0x1F（DEL 0x7F 视情况可保留或拒绝）
		if b < 0x20 && b != '\t' && b != '\n' && b != '\f' && b != '\r' {
			return true
		}
	}
	return false
}

func sha256File(path string) (string, error) {
	f, err := os.Open(path)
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
	dstHash, dstErr := sha256File(dstFile)
	srcHash, srcErr := sha256File(srcFile)

	dstInfo, _ := os.Stat(dstFile)
	srcInfo, _ := os.Stat(srcFile)

	var dstSize, srcSize int64 = -1, -1
	if dstInfo != nil {
		dstSize = dstInfo.Size()
	}
	if srcInfo != nil {
		srcSize = srcInfo.Size()
	}

	fmt.Printf("Destination (%s):\n", dstFile)
	fmt.Printf("  size   : %d\n", dstSize)
	if dstErr != nil {
		fmt.Printf("  sha256 : error (%v)\n", dstErr)
	} else {
		fmt.Printf("  sha256 : %s\n", dstHash)
	}

	fmt.Printf("Staged      (%s):\n", srcFile)
	fmt.Printf("  size   : %d\n", srcSize)
	if srcErr != nil {
		fmt.Printf("  sha256 : error (%v)\n", srcErr)
	} else {
		fmt.Printf("  sha256 : %s\n", srcHash)
	}
}

func printPreview(path string, maxLines int) {
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		fmt.Printf("[Symlink] -> %s\n", target)
		return
	}
	if !isPlainTextFile(path) {
		sum, hashErr := sha256File(path)
		size := int64(0)
		if info != nil {
			size = info.Size()
		}
		fmt.Println("[Binary file]")
		fmt.Printf("  size   : %d\n", size)
		if hashErr != nil {
			fmt.Printf("  sha256 : error (%v)\n", hashErr)
		} else {
			fmt.Printf("  sha256 : %s\n", sum)
		}
		return
	}

	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	count := 0
	for scanner.Scan() && count < maxLines {
		fmt.Println(scanner.Text())
		count++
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
		t1, _ := os.Readlink(src)
		t2, _ := os.Readlink(dst)
		return t1 == t2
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
	b1, err1 := os.ReadFile(src)
	b2, err2 := os.ReadFile(dst)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(b1, b2)
}

func showColorDiff(oldFile, newFile string) {
	cmd := exec.Command("diff", "-u", oldFile, newFile)
	out, err := cmd.CombinedOutput()
	// diff 退出码 0 表示相同、1 表示有差异，均属正常；退出码 2 或执行失败才是真正的错误
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			fmt.Fprintf(os.Stderr, "Error running diff (%s vs %s): %v\n", oldFile, newFile, err)
			if len(out) > 0 {
				fmt.Println(string(out))
			}
			return
		}
	}
	lines := strings.Split(string(out), "\n")
	for _, line := range lines {
		switch {
		case strings.HasPrefix(line, "---"), strings.HasPrefix(line, "+++"):
			fmt.Printf("%s%s%s\n", colorCyan, line, colorReset)
		case strings.HasPrefix(line, "-"):
			fmt.Printf("%s%s%s\n", colorRed, line, colorReset)
		case strings.HasPrefix(line, "+"):
			fmt.Printf("%s%s%s\n", colorGreen, line, colorReset)
		default:
			fmt.Println(line)
		}
	}
}

func runSdiffMerge(oldFile, newFile string) (string, bool) {
	tmpFile, err := os.CreateTemp("", "cfgmerge.merge.*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "  -> Error creating merge temp file: %v\n", err)
		return "", false
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()

	fmt.Println("Hint: sdiff side-by-side merge (l=keep left server file, r=use right staged file, eb=edit both)")
	cmd := exec.Command("sdiff", "-o", tmpPath, oldFile, newFile)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	// sdiff 退出码 0/1 表示合并已完成（1 表示存在差异），2 或执行失败才是错误
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); !ok || exitErr.ExitCode() != 1 {
			fmt.Fprintf(os.Stderr, "  -> sdiff merge failed: %v\n", err)
			os.Remove(tmpPath)
			return "", false
		}
	}
	return tmpPath, true
}

func installFile(src, dst, backupRoot string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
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
		bakPath := filepath.Join(backupRoot, dst)
		if err := os.MkdirAll(filepath.Dir(bakPath), 0755); err != nil {
			return err
		}
		if err := copyEntry(dst, bakPath, dstLstat); err != nil {
			return fmt.Errorf("backup failed: %w", err)
		}

		if dstLstat.Mode().IsRegular() {
			if stat, ok := dstLstat.Sys().(*syscall.Stat_t); ok {
				origUID = int(stat.Uid)
				origGID = int(stat.Gid)
				origMode = dstLstat.Mode().Perm()
				hasOrigMeta = true
			}
		}
		fmt.Printf("  -> Original backed up to %s\n", bakPath)
	}

	if srcLstat.Mode()&os.ModeSymlink != 0 {
		if exists {
			os.Remove(dst)
		}
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		fmt.Printf("  -> Installed symlink: %s -> %s\n", dst, target)
		return nil
	}

	finalMode := srcLstat.Mode().Perm()
	if hasOrigMeta {
		finalMode = origMode
	}

	if err := copyRegularFile(src, dst, finalMode); err != nil {
		return err
	}

	if hasOrigMeta {
		if err := os.Chown(dst, origUID, origGID); err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to preserve ownership %d:%d: %v (permissions %04o were preserved)\n", origUID, origGID, err, origMode)
		} else {
			fmt.Printf("  -> Updated and preserved metadata (%04o, %d:%d)\n", origMode, origUID, origGID)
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

func copyEntry(src, dst string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
		// 备份链接本身的同时，把链接目标的当前内容快照到 <备份路径>.content，
		// 避免目标文件日后变化导致备份失真（读取失败如悬空链接则跳过快照）
		content, rerr := os.ReadFile(src)
		if rerr != nil {
			return nil
		}
		mode := fs.FileMode(0600)
		if tinfo, serr := os.Stat(src); serr == nil {
			mode = tinfo.Mode().Perm()
		}
		if werr := os.WriteFile(dst+".content", content, mode); werr != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: failed to snapshot symlink target content: %v\n", werr)
		}
		return nil
	}
	return copyRegularFile(src, dst, info.Mode().Perm())
}

func copyRegularFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	// 先写入同目录临时文件再原子重命名：中途失败不破坏原文件，且 rename 不会跟随目标符号链接
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cfgmerge.tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)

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
