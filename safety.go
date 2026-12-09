package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unicode"
)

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

// reverifyParentDir 是 ensureParentDir 的只读镜像：写盘前对目标父目录再次执行逐组件检查，
// 不创建任何组件。初始校验到实际写盘之间可能隔着备份等耗时 I/O，攻击者可在该窗口内把
// 中间目录组件 rename 成符号链接；单次叶子级 Lstat 会穿透中间链接照常放行，必须整链复查。
func reverifyParentDir(rootDir, targetParent string) error {
	cleanRoot := filepath.Clean(rootDir)
	cleanParent := filepath.Clean(targetParent)
	if rel, err := filepath.Rel(cleanRoot, cleanParent); err == nil && rel != "." && !isOutsideRel(rel) {
		info, err := os.Lstat(cleanRoot)
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to traverse symlink directory: %s", cleanRoot)
		}
		if !info.IsDir() {
			return fmt.Errorf("base path is not a directory: %s", cleanRoot)
		}
		return walkPathComponents(cleanRoot, rel, 0, false, false)
	}
	return verifyPathChainNoSymlink(cleanParent)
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

// validatePathNoUnsafeRunes 校验路径参数不包含控制字符或 Unicode BiDi 字符。
func validatePathNoUnsafeRunes(label, p string) error {
	if hasUnsafeFileName(p) {
		return fmt.Errorf("%s path contains control or unsafe characters: %q", label, p)
	}
	return nil
}
