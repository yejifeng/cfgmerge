package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"strings"
)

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
		// 与快照路径保持一致的大小上限，防止超大目标长时间阻塞预览；超限时明确标注截断。
		h := sha256.New()
		n, cerr := io.CopyN(h, f, maxSymlinkSnapBytes+1)
		if cerr != nil && cerr != io.EOF {
			fmt.Printf("  sha256 : error (%v)\n", cerr)
		} else {
			sum := hex.EncodeToString(h.Sum(nil))
			if n > maxSymlinkSnapBytes {
				sum += fmt.Sprintf(" (truncated at %d bytes)", maxSymlinkSnapBytes)
			}
			fmt.Printf("  sha256 : %s\n", sum)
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
	// 执行前二次校验，收窄 init 阶段校验与真正 exec 之间的 TOCTOU 窗口。
	if err := verifyBinarySecurity(diffBin, false); err != nil {
		fmt.Fprintf(os.Stderr, "Error running diff (%s vs %s): trusted diff binary check failed: %v\n", sanitizeText(oldFile), sanitizeText(newFile), err)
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
// 返回合并结果临时文件路径与 ok；ok 为 false 表示工具不可用或合并流程未能开始。
func runSdiffMerge(oldFile, newFile string, session *termSession) (string, bool) {
	if sdiffBin == "" {
		fmt.Fprintf(os.Stderr, "  -> sdiff merge unavailable: trusted sdiff binary not found\n")
		return "", false
	}
	// 执行前二次校验，收窄 init 阶段校验与真正 exec 之间的 TOCTOU 窗口。
	if err := verifyBinarySecurity(sdiffBin, false); err != nil {
		fmt.Fprintf(os.Stderr, "  -> sdiff merge unavailable: trusted sdiff binary check failed: %v\n", err)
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
