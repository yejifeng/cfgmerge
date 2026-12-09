package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"unicode/utf8"
)

// fileInspectMeta 缓存单次条目对比时的元信息、符号链接目标、文本检测结果与 SHA-256 摘要，
// 避免同一条目在分类、相同内容判定与后续展示阶段重复执行 Lstat / Readlink / 磁盘 I/O。
type fileInspectMeta struct {
	path       string
	info       fs.FileInfo
	isText     bool
	hasText    bool
	sha256Hex  string
	sha256Err  error
	hasHash    bool
	linkTarget string
	linkErr    error
	hasLink    bool
}

// newFileInspectMeta 构造条目元信息缓存对象。
func newFileInspectMeta(path string, info fs.FileInfo) *fileInspectMeta {
	return &fileInspectMeta{
		path: path,
		info: info,
	}
}

// ensureText 懒加载并缓存纯文本判定结果。
func (m *fileInspectMeta) ensureText() bool {
	if m.hasText {
		return m.isText
	}
	m.isText = isPlainTextFileWithInfo(m.path, m.info)
	m.hasText = true
	return m.isText
}

// ensureSHA256 懒加载并缓存文件 SHA-256 十六进制摘要。
func (m *fileInspectMeta) ensureSHA256() (string, error) {
	if m.hasHash {
		return m.sha256Hex, m.sha256Err
	}
	m.sha256Hex, m.sha256Err = sha256File(m.path)
	m.hasHash = true
	return m.sha256Hex, m.sha256Err
}

// ensureReadlink 懒加载并缓存符号链接的 os.Readlink 目标路径。
func (m *fileInspectMeta) ensureReadlink() (string, error) {
	if m.hasLink {
		return m.linkTarget, m.linkErr
	}
	m.linkTarget, m.linkErr = os.Readlink(m.path)
	m.hasLink = true
	return m.linkTarget, m.linkErr
}

// validateTextSample 校验文本样本：拒绝 NUL 字节与异常控制字符，
// 对尾部可能被截断的多字节 UTF-8 序列回退后再校验合法性。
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

// readSampleAt 定位到指定偏移读取样本缓冲区并执行文本合法性校验。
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

// isPlainTextFileWithInfo 复用已获取的 Lstat 元信息判断文件是否为纯文本，避免重复 Lstat。
// 超过 fullTextCheckMax（1MB）的大文件按固定步长抽样检测以兼顾性能与内存；步长间隙内的异常字节可能漏检（已知折中）。
func isPlainTextFileWithInfo(path string, info fs.FileInfo) bool {
	if info == nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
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
		// Lstat 大小可能已过期，读取上限多取 1 字节以检测并拒绝读取期间增长超限的文件。
		data, err := io.ReadAll(io.LimitReader(f, fullTextCheckMax+1))
		if err != nil || int64(len(data)) > fullTextCheckMax {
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

// sanitizeText 将危险控制字符与 BiDi 覆写字符转义为可读字面量，同时保留正常的 \t 与 \n。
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

// hasAbnormalControlChars 检查字节切片中是否存在除常见空白符 (\t, \n, \f, \r) 外的 ASCII 控制字符。
func hasAbnormalControlChars(data []byte) bool {
	for _, b := range data {
		if b < 0x20 && b != '\t' && b != '\n' && b != '\f' && b != '\r' {
			return true
		}
	}
	return false
}

// fileModeMeta 封装已存在普通文件的属主与权限元信息，简化备份与安装传参。
type fileModeMeta struct {
	uid   int
	gid   int
	mode  fs.FileMode
	valid bool
}

// metaFromStatInfo 从普通文件的 FileInfo 提取属主与权限位元数据。
// stripSpecial 为 true 时剥离 setuid/setgid/sticky 特权位，遵循最小权限原则。
func metaFromStatInfo(info fs.FileInfo, stripSpecial bool) fileModeMeta {
	if info == nil || !info.Mode().IsRegular() {
		return fileModeMeta{}
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return fileModeMeta{}
	}
	return fileModeMeta{
		uid:   int(st.Uid),
		gid:   int(st.Gid),
		mode:  permBits(info.Mode(), stripSpecial),
		valid: true,
	}
}

// applyOwnershipAndMode 向目标文件应用属主与权限位，并返回是否完整还原元数据。
// 任一步骤失败均输出明确告警，避免在未成功还原时误报元数据已完整保留。
func applyOwnershipAndMode(path string, uid, gid int, mode fs.FileMode, label string) bool {
	if err := os.Chown(path, uid, gid); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Warning: %s failed (%d:%d): %v (mode %s)\n", label, uid, gid, err, modeOctal(mode))
		return false
	}
	if err := os.Chmod(path, mode); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Warning: failed to restore permission bits (%s): %v\n", modeOctal(mode), err)
		return false
	}
	return true
}

// specialBits 提取 setuid / setgid / sticky 特殊权限位。
func specialBits(m fs.FileMode) fs.FileMode {
	return m & (os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
}

// permBits 组合权限位；当 stripSpecial 为 true 时剥离 setuid/setgid/sticky 位。
func permBits(m fs.FileMode, stripSpecial bool) fs.FileMode {
	if stripSpecial {
		return m.Perm()
	}
	return m.Perm() | specialBits(m)
}

// modeOctal 将 fs.FileMode（含特殊权限位）格式化为 4 位八进制字符串。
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

// errNotRegularFile 标识打开路径指向非普通文件（如 FIFO/设备节点/目录），供调用方用 errors.Is 判定。
var errNotRegularFile = errors.New("not a regular file")

// openRegularFile 使用 O_NONBLOCK 打开文件并验证 f.Stat() 为普通文件，防止 FIFO/设备节点阻塞读取。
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
		return nil, fmt.Errorf("%w: %s (mode %s)", errNotRegularFile, path, finfo.Mode().String())
	}
	return f, nil
}

// sha256File 计算普通文件的 SHA-256 摘要并返回小写十六进制字符串。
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
