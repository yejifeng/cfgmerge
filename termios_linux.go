//go:build linux

package main

import "syscall"

// termiosIoctlGet 返回读取 termios 的 ioctl 编号（Linux TCGETS，随架构不同由 syscall 包提供正确取值）。
func termiosIoctlGet() uintptr { return syscall.TCGETS }

// termiosIoctlSet 返回写入 termios 的 ioctl 编号（Linux TCSETS，随架构不同由 syscall 包提供正确取值）。
func termiosIoctlSet() uintptr { return syscall.TCSETS }
