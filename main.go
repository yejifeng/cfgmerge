package main

import (
	"bufio"
	"bytes"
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

	backupRoot := filepath.Join("/var/backups/cfgmerge", time.Now().Format("20060102_150405"))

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

func printPreview(path string, maxLines int) {
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		fmt.Printf("[Symlink] -> %s\n", target)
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
	out, _ := cmd.CombinedOutput()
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
		return "", false
	}
	tmpPath := tmpFile.Name()
	tmpFile.Close()

	fmt.Println("Hint: sdiff side-by-side merge (l=keep left server file, r=use right staged file, eb=edit both)")
	cmd := exec.Command("sdiff", "-o", tmpPath, oldFile, newFile)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	_ = cmd.Run()

	info, err := os.Stat(tmpPath)
	if err != nil || info.Size() == 0 {
		return tmpPath, false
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

	if err := copyRegularFile(src, dst, srcLstat.Mode().Perm()); err != nil {
		return err
	}

	if hasOrigMeta {
		_ = os.Chown(dst, origUID, origGID)
		_ = os.Chmod(dst, origMode)
		fmt.Printf("  -> Updated and preserved metadata (%04o, %d:%d)\n", origMode, origUID, origGID)
	} else {
		_ = os.Chown(dst, 0, 0)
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
		return os.Symlink(target, dst)
	}
	return copyRegularFile(src, dst, info.Mode().Perm())
}

func copyRegularFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()

	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Close()
}
