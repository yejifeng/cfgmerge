//go:build darwin || freebsd || netbsd || openbsd

package main

import "syscall"

// termiosIoctlGet 返回读取 termios 的 ioctl 编号（BSD/macOS TIOCGETA）。
func termiosIoctlGet() uintptr { return syscall.TIOCGETA }

// termiosIoctlSet 返回写入 termios 的 ioctl 编号（BSD/macOS TIOCSETA）。
func termiosIoctlSet() uintptr { return syscall.TIOCSETA }
