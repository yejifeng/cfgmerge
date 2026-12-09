package main

import (
	"crypto/rand"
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
	if err := copyEntry(dst, bakPath, dstLstat); err != nil {
		return fileModeMeta{}, fmt.Errorf("backup failed: %w", err)
	}
	meta := metaFromStatInfo(dstLstat, true)
	fmt.Printf("  -> Original backed up to %s\n", bakPath)
	return meta, nil
}

// installSymlinkEntry 安装符号链接条目；覆盖已有目标时先在同目录创建临时符号链接再原子 Rename，
// 避免直接 os.Symlink 报 EEXIST 或写穿原目标。
func installSymlinkEntry(src, dst string, exists bool) error {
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
	} else {
		if err := checkDirEntry(filepath.Dir(dst), false); err != nil {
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
func installRegularEntry(src, dst string, srcLstat fs.FileInfo, origMeta fileModeMeta, stripSpecialBits bool) error {
	if !srcLstat.Mode().IsRegular() {
		return fmt.Errorf("refusing to install special file (mode %s)", srcLstat.Mode().String())
	}

	// 覆盖已有文件时继承原文件的权限位（按需剥离特权位）；新建文件时使用暂存文件权限位，
	// 组/全局可写位会带来多用户主机上的提权面，统一剥离并明确告警。
	finalMode := permBits(srcLstat.Mode(), stripSpecialBits)
	if origMeta.valid {
		finalMode = permBits(origMeta.mode, stripSpecialBits)
	} else if hasGroupOrWorldWritable(finalMode) {
		finalMode &^= 0o022
		fmt.Fprintf(os.Stderr, "  -> Warning: stripped group/world-writable bits for new file (mode %s): %s\n", modeOctal(finalMode), dst)
	}

	if err := copyRegularFile(src, dst, finalMode, srcLstat); err != nil {
		return err
	}

	if origMeta.valid {
		if applyOwnershipAndMode(dst, origMeta.uid, origMeta.gid, finalMode, "preserve ownership") {
			fmt.Printf("  -> Updated and preserved metadata (%s, %d:%d)\n", modeOctal(finalMode), origMeta.uid, origMeta.gid)
		} else {
			fmt.Printf("  -> Updated file content, but metadata restoration was incomplete (target mode %s, %d:%d)\n", modeOctal(finalMode), origMeta.uid, origMeta.gid)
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

// installFileWithOptions 先备份已有目标（若存在），再将暂存普通文件或符号链接安装到目标路径。
func installFileWithOptions(src, dst, destRoot, backupRoot string, stripSpecialBits bool) error {
	if err := ensureParentDir(destRoot, filepath.Dir(dst), 0o755); err != nil {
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
		return installSymlinkEntry(src, dst, exists)
	}
	return installRegularEntry(src, dst, srcLstat, origMeta, stripSpecialBits)
}

// createTempSymlink 在指定目录生成随机后缀的临时符号链接，用于安全原子替换已有条目。
func createTempSymlink(dir, target string) (string, error) {
	// 创建前二次复查目标目录，收窄调用方校验与本函数写盘之间的 TOCTOU 窗口。
	if err := checkDirEntry(dir, false); err != nil {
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
func copyEntry(src, dst string, info fs.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(src)
		if err != nil {
			return err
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
	if err := copyRegularFile(src, dst, safePerm, info); err != nil {
		return err
	}
	if meta := metaFromStatInfo(info, true); meta.valid {
		_ = applyOwnershipAndMode(dst, meta.uid, meta.gid, safePerm, "preserve backup ownership")
	}
	return nil
}

// copyRegularFile 先在目标同目录创建临时文件并 fsync，最后 Rename 原子替换，防止半写文件暴露。
// expectSrc 非 nil 时校验源文件 Dev/Inode/大小/mtime 未变化，拒绝对比后被替换的源文件（TOCTOU）。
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

	// 写入前二次复查目标父目录，收窄早期校验与 CreateTemp/Rename 之间的 TOCTOU 窗口。
	if err := checkDirEntry(filepath.Dir(dst), false); err != nil {
		return fmt.Errorf("destination directory changed or unsafe: %w", err)
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".cfgmerge.tmp.*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	buf := make([]byte, copyBufSize)
	if _, err := io.CopyBuffer(tmp, in, buf); err != nil {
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
