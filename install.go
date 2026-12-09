package main

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// maxSymlinkSnapBytes 限制符号链接目标快照的最大字节数，防止超大目标拖垮备份或耗尽磁盘。
var maxSymlinkSnapBytes int64 = 16 * 1024 * 1024

// installExpect 绑定交互菜单出现前用户已审阅的源条目特征（普通文件/符号链接/特殊文件类型 + 内容指纹）。
// 安装时若源内容或类型与审阅时不一致则拒绝安装，防止预览与写盘之间的审批绕过。
// bound 为 false 表示未建立绑定（如 sdiff 合并产物安装或预览阶段读取失败）。
type installExpect struct {
	bound         bool
	isSymlink     bool
	isRegular     bool
	sha256Hex     string
	symlinkTarget string
}

// captureInstallExpect 采集源条目的当前类型与内容指纹，作为安装前的审批绑定。
// 普通文件哈希失败时退化为未绑定并输出告警；安装阶段仍受 expectSrc 自洽校验保护。
func captureInstallExpect(src string) installExpect {
	info, err := os.Lstat(src)
	if err != nil {
		fmt.Fprintf(os.Stderr, "  -> Warning: cannot bind install review for %s: %v\n", src, err)
		return installExpect{}
	}
	return captureInstallExpectWithMeta(newFileInspectMeta(src, info))
}

// captureInstallExpectWithMeta 基于已获取的元信息快照构建审批绑定，复用其中的
// Readlink / SHA-256 缓存，确保绑定值与用户刚看到的类型和摘要完全一致。
// meta 为 nil 或指纹采集失败时返回零值（未绑定）。
func captureInstallExpectWithMeta(meta *fileInspectMeta) installExpect {
	if meta == nil || meta.info == nil {
		return installExpect{}
	}
	if meta.info.Mode()&os.ModeSymlink != 0 {
		target, err := meta.ensureReadlink()
		if err != nil {
			fmt.Fprintf(os.Stderr, "  -> Warning: cannot bind install review for %s: %v\n", meta.path, err)
			return installExpect{}
		}
		return installExpect{bound: true, isSymlink: true, symlinkTarget: target}
	}
	if !meta.info.Mode().IsRegular() {
		// 特殊文件内容不可读，仅绑定“非常规文件”类型：安装阶段变为普通文件即拒绝。
		return installExpect{bound: true, isRegular: false}
	}
	sum, err := meta.ensureSHA256()
	if err != nil {
		fmt.Fprintf(os.Stderr, "  -> Warning: cannot bind install review for %s: %v\n", meta.path, err)
		return installExpect{}
	}
	return installExpect{bound: true, isRegular: true, sha256Hex: sum}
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
	if err := copyEntry(backupRoot, dst, bakPath, dstLstat); err != nil {
		return fileModeMeta{}, fmt.Errorf("backup failed: %w", err)
	}
	meta := metaFromStatInfo(dstLstat, true)
	fmt.Printf("  -> Original backed up to %s\n", bakPath)
	return meta, nil
}

// installSymlinkEntry 安装符号链接条目；覆盖已有目标时先在同目录创建临时符号链接再原子 Rename，
// 避免直接 os.Symlink 报 EEXIST 或写穿原目标。rootDir 用于写盘前的目标目录整链复查。
// expect 与预览时绑定时会校验链接目标字符串，防止审阅后目标被改写。
func installSymlinkEntry(rootDir, src, dst string, expect installExpect, exists bool) error {
	target, err := os.Readlink(src)
	if err != nil {
		return fmt.Errorf("read staged symlink: %w", err)
	}
	if expect.bound && expect.isSymlink && target != expect.symlinkTarget {
		return fmt.Errorf("symlink target changed after review, refusing to install: %s", src)
	}
	if exists {
		tmpLinkPath, terr := createTempSymlink(rootDir, filepath.Dir(dst), target)
		if terr != nil {
			return terr
		}
		defer func() {
			unregisterActiveTemp(tmpLinkPath)
			_ = os.Remove(tmpLinkPath)
		}()
		if err := os.Rename(tmpLinkPath, dst); err != nil {
			return fmt.Errorf("replace destination with symlink: %w", err)
		}
	} else {
		if err := reverifyParentDir(rootDir, filepath.Dir(dst)); err != nil {
			return fmt.Errorf("destination directory changed or unsafe: %w", err)
		}
		if err := os.Symlink(target, dst); err != nil {
			return err
		}
	}
	fmt.Printf("  -> Installed symlink: %s -> %s\n", dst, sanitizeText(target))
	return nil
}

// installRegularEntry 安装普通文件并处理目标权限/属主继承与状态提示：
// 当覆盖已有文件时，只有属主与权限位均成功还原才报告“已完整保留元数据”，否则明确提示部分降级。
// 属主在 Rename 前应用到临时文件 fd 上，避免 Rename 后按路径 chown 被符号链接/硬链接替换劫持。
func installRegularEntry(rootDir, src, dst string, srcLstat fs.FileInfo, origMeta fileModeMeta, stripSpecialBits bool, expect installExpect) error {
	if !srcLstat.Mode().IsRegular() {
		return fmt.Errorf("refusing to install special file (mode %s)", srcLstat.Mode().String())
	}

	// 覆盖已有文件时继承原文件的权限位（按需剥离特权位）；新建文件时使用暂存文件权限位，
	// 组/全局可写位会带来多用户主机上的提权面，统一剥离并明确告警。
	finalMode := permBits(srcLstat.Mode(), stripSpecialBits)
	var owner *fileModeMeta
	ownerLabel := ""
	if origMeta.valid {
		finalMode = permBits(origMeta.mode, stripSpecialBits)
		owner = &fileModeMeta{uid: origMeta.uid, gid: origMeta.gid, valid: true}
		ownerLabel = "preserve ownership"
	} else {
		if hasGroupOrWorldWritable(finalMode) {
			finalMode &^= 0o022
			fmt.Fprintf(os.Stderr, "  -> Warning: stripped group/world-writable bits for new file (mode %s): %s\n", modeOctal(finalMode), dst)
		}
		if os.Geteuid() == 0 {
			owner = &fileModeMeta{uid: 0, gid: 0, valid: true}
			ownerLabel = "chown root:root"
		}
	}

	chownOK, err := copyRegularFile(rootDir, src, dst, finalMode, srcLstat, owner, ownerLabel, expect)
	if err != nil {
		return err
	}

	if origMeta.valid {
		if chownOK {
			fmt.Printf("  -> Updated and preserved metadata (%s, %d:%d)\n", modeOctal(finalMode), origMeta.uid, origMeta.gid)
		} else {
			fmt.Printf("  -> Updated file content, but metadata restoration was incomplete (target mode %s, %d:%d)\n", modeOctal(finalMode), origMeta.uid, origMeta.gid)
		}
	} else {
		fmt.Printf("  -> Installed new file: %s\n", dst)
	}
	return nil
}

// installFileWithOptions 先备份已有目标（若存在），再将暂存普通文件或符号链接安装到目标路径。
// expect 为交互菜单出现前采集的源条目指纹；安装时类型或内容不符即拒绝，防止审批绕过。
func installFileWithOptions(src, dst, destRoot, backupRoot string, stripSpecialBits bool, expect installExpect) error {
	if err := ensureParentDir(destRoot, filepath.Dir(dst), 0o700); err != nil {
		return err
	}

	srcLstat, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if expect.bound && expect.isSymlink != (srcLstat.Mode()&os.ModeSymlink != 0) {
		return fmt.Errorf("source entry type changed after review, refusing to install: %s", src)
	}
	if expect.bound && expect.isRegular != srcLstat.Mode().IsRegular() {
		return fmt.Errorf("source entry type changed after review, refusing to install: %s", src)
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
		return installSymlinkEntry(destRoot, src, dst, expect, exists)
	}
	return installRegularEntry(destRoot, src, dst, srcLstat, origMeta, stripSpecialBits, expect)
}

// createTempSymlink 在指定目录生成随机后缀的临时符号链接，用于安全原子替换已有条目。
func createTempSymlink(rootDir, dir, target string) (string, error) {
	// 创建前对目标目录整链二次复查，收窄调用方校验与本函数写盘之间的 TOCTOU 窗口。
	if err := reverifyParentDir(rootDir, dir); err != nil {
		return "", fmt.Errorf("destination directory changed or unsafe: %w", err)
	}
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
		registerActiveTemp(p)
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
	// 快照成功保留时仅注销登记；中断/失败路径统一由登记表与显式 Remove 清理。
	registerActiveTemp(snapPath)
	defer unregisterActiveTemp(snapPath)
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
func copyEntry(rootDir, src, dst string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
		}
		// 写盘前整链复查备份父目录，收窄初始校验与 Symlink/快照创建之间的 TOCTOU 窗口。
		if err := reverifyParentDir(rootDir, filepath.Dir(dst)); err != nil {
			return fmt.Errorf("backup directory changed or unsafe: %w", err)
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
	var owner *fileModeMeta
	ownerLabel := ""
	if meta := metaFromStatInfo(info, true); meta.valid {
		owner = &meta
		ownerLabel = "preserve backup ownership"
	}
	_, err := copyRegularFile(rootDir, src, dst, safePerm, info, owner, ownerLabel, installExpect{})
	return err
}

// copyRegularFile 先在目标同目录创建临时文件并 fsync，最后 Rename 原子替换，防止半写文件暴露。
// owner 非 nil 时在 Rename 前把属主应用到临时文件 fd 上，避免 Rename 后按路径 chown 被
// 目录内符号链接或硬链接替换劫持（rename→chown 竞态）；ownerLabel 用于属主应用失败时的告警。
// expectSrc 非 nil 时校验源文件 Dev/Inode/大小/mtime 未变化，拒绝对比后被替换的源文件（TOCTOU）。
// expect 携带审阅时绑定的内容摘要时，边拷贝边哈希并在 Rename 前比对，
// 确保原子替换的字节与用户批准的内容完全一致。
func copyRegularFile(rootDir, src, dst string, mode fs.FileMode, expectSrc os.FileInfo, owner *fileModeMeta, ownerLabel string, expect installExpect) (chownOK bool, err error) {
	chownOK = true
	in, err := openRegularFile(src)
	if err != nil {
		return chownOK, err
	}
	defer in.Close()

	if expectSrc != nil {
		finfo, err := in.Stat()
		if err != nil {
			return chownOK, err
		}
		st1, ok1 := finfo.Sys().(*syscall.Stat_t)
		st2, ok2 := expectSrc.Sys().(*syscall.Stat_t)
		if ok1 && ok2 && (st1.Dev != st2.Dev || st1.Ino != st2.Ino || finfo.Size() != expectSrc.Size() || !finfo.ModTime().Equal(expectSrc.ModTime())) {
			return chownOK, fmt.Errorf("%s: changed during operation, refusing to copy", src)
		}
	}

	// 写入前对目标父目录整链二次复查，收窄早期校验与 CreateTemp/Rename 之间的 TOCTOU 窗口。
	if err := reverifyParentDir(rootDir, filepath.Dir(dst)); err != nil {
		return chownOK, fmt.Errorf("destination directory changed or unsafe: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cfgmerge.tmp.*")
	if err != nil {
		return chownOK, err
	}
	tmpPath := tmp.Name()
	registerActiveTemp(tmpPath)
	defer func() {
		unregisterActiveTemp(tmpPath)
		_ = os.Remove(tmpPath)
	}()

	buf := make([]byte, copyBufSize)
	if expect.bound && expect.sha256Hex != "" {
		h := sha256.New()
		if _, err := io.CopyBuffer(io.MultiWriter(tmp, h), in, buf); err != nil {
			tmp.Close()
			return chownOK, err
		}
		if hex.EncodeToString(h.Sum(nil)) != expect.sha256Hex {
			tmp.Close()
			return chownOK, fmt.Errorf("%s: content changed after review, refusing to install", src)
		}
	} else if _, err := io.CopyBuffer(tmp, in, buf); err != nil {
		tmp.Close()
		return chownOK, err
	}
	// 属主必须在 Rename 前应用到本 fd：Rename 之后目标路径可能已被替换为攻击者
	// 控制的符号链接/硬链接，届时按路径 chown/chmod 会作用到任意文件。
	if owner != nil {
		if cErr := tmp.Chown(owner.uid, owner.gid); cErr != nil {
			chownOK = false
			if ownerLabel != "" {
				fmt.Fprintf(os.Stderr, "  -> Warning: %s failed (%d:%d): %v (mode %s)\n", ownerLabel, owner.uid, owner.gid, cErr, modeOctal(mode))
			}
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return chownOK, err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return chownOK, err
	}
	if err := tmp.Close(); err != nil {
		return chownOK, err
	}
	return chownOK, os.Rename(tmpPath, dst)
}
