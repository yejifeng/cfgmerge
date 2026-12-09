# cfgmerge

[![GitHub Release](https://img.shields.io/github/v/release/yejifeng/cfgmerge?style=flat-square&color=blue)](https://github.com/yejifeng/cfgmerge/releases)
[![Release Status](https://img.shields.io/github/actions/workflow/status/yejifeng/cfgmerge/release.yaml?style=flat-square)](https://github.com/yejifeng/cfgmerge/actions/workflows/release.yaml)
[![Go Version](https://img.shields.io/github/go-mod/go-version/yejifeng/cfgmerge?style=flat-square)](https://go.dev/)
[![License](https://img.shields.io/github/license/yejifeng/cfgmerge?style=flat-square&color=green)](https://github.com/yejifeng/cfgmerge/blob/main/LICENSE)

一个交互式配置文件合并/部署工具，用 Go 编写。它将一个“暂存目录”（staged directory，通常是你维护的服务器配置 Git 仓库）中的文件，逐一与目标根目录（默认 `/`）下的对应文件进行比对，并以交互方式完成安装、覆盖或并排合并。特别适合 FreeBSD/Linux 服务器上管理 `/etc` 等系统配置的场景。

## 特性

- **逐文件交互式处理**：对每个文件给出清晰的 `[NEW FILE]` / `[DIFF DETECTED]` / `[BINARY DIFF DETECTED]` 提示和彩色 diff（二进制文件显示双方 size + sha256 对比），由你决定安装、跳过或退出
- **sdiff 交互式合并**：目标文件与暂存文件都有改动时，可调用 `sdiff` 做并排合并（`l` 保留服务器版本、`r` 采用暂存版本、`eb` 手工编辑），合并结果先预览再确认安装；`sdiff` 以退出码 1 结束（可能为中途放弃）时会提示合并可能不完整，以预览确认结果为准；安装失败时会保留临时文件并打印重试路径
- **自动备份与隔离存放**：覆盖已有文件前，原文件（含符号链接）会备份到独立的备份基目录（默认 `/var/backups/cfgmerge`，可通过 `-b` / `--backup-dir` 指定），避免污染 `dest_root` 目标目录树：
  - 当 `dest_root` 为 `/` 时，写入 `<backup_base>/<纳秒时间戳>-<随机后缀>/<目标绝对路径>`
  - 当指定其他 `dest_root` 时，映射到 `<backup_base>/runs/<纳秒时间戳>-<随机后缀>/<去掉前导斜杠的 dest_root>/<相对路径>`
- **原子安装**：先写入同目录临时文件并执行 `Sync`（fsync）再原子重命名（`os.Rename`），磁盘写满或中途中断都不会破坏目标文件；覆盖符号链接时先创建临时符号链接再替换链接本身，绝不写穿到链接指向的目标文件
- **保留属主与常规权限（默认剥离特权位）**：覆盖已有文件时保留其 uid/gid 与常规权限位（例如 `0600`）；无论覆盖还是新装，`setuid`/`setgid`/`sticky` 特殊权限位默认都会被剥离以降低提权风险（新装文件的组/全局可写位会保留但输出告警）。新安装文件在以 `root` 运行时归 `root:root`
- **符号链接与快照支持**：正确比较、安装和备份符号链接；备份时以 `0600` 权限尝试把链接目标内容快照到同名 `.content` 文件（若该路径已被同名真实文件的备份占用，则回退随机后缀；断链或目录链接会自动跳过；超出大小上限 `maxSymlinkSnapBytes`，默认 16 MiB，会告警并清理超限快照）
- **终端分页与安全清洗**：
  - 在交互终端（stdin/stdout 为字符设备）预览长内容或 diff 时自动分页，按 `Space` 翻下一页、按 `q`/`Q` 跳过当前条目预览
  - 自动过滤含控制字符或 Unicode BiDi 格式字符（如 `U+061C`、`U+200E..U+200F`、`U+202A..U+202E`、`U+2066..U+2069`）的文件名/路径，并在终端输出时转义危险字符，防止终端注入或视觉欺骗
  - 拦截越界相对路径与符号链接目录穿越，并校验 `diff` / `sdiff` 二进制安全性（拒绝符号链接、组/全局可写或不可信属主，以及位于符号链接或组/全局可写（非 sticky）目录中的二进制）
- **特殊文件防护**：目录、FIFO、设备等特殊文件不会被读取比较、安装或备份（以 `O_NONBLOCK` 打开并校验普通文件，不会因读取无写者的 FIFO 而阻塞）
- **dry-run 预览**：`--dry-run` / `-n` 只查看差异和统计，不写盘、不备份
- **终端感知输出**：stdout 重定向到管道或文件时自动关闭 ANSI 颜色码
- **安全中断**：`Ctrl-C` / `SIGINT` / `SIGTERM` 会先恢复终端状态、清理会话临时文件，再以状态码 1 退出
- **零依赖**：仅使用 Go 标准库，静态编译（`CGO_ENABLED=0`），依赖系统自带的 `diff` / `sdiff` 命令
- **跳过噪声文件**：自动忽略暂存目录中的 VCS 元数据目录（`.git/`、`.svn/`、`.hg/`、`CVS/`）以及 `.DS_Store`、`.gitignore`、`.gitattributes`、`.gitmodules` 文件

## 安装

### 方式一：Homebrew（推荐 macOS / Linux 用户）
自动安装 `cfgmerge` 及所需的 `diffutils`（`diff` / `sdiff`）依赖：
```bash
brew install yejifeng/tools/cfgmerge
```

### 方式二：下载预编译二进制文件（推荐 FreeBSD / Linux 服务器）
前往 [GitHub Releases](https://github.com/yejifeng/cfgmerge/releases) 下载对应系统与架构的压缩包，解压即可直接运行（零外部运行时依赖）：

```bash
# 以 Linux amd64 为例（请将 VERSION 替换为最新版本号，如 1.0.0）
VERSION=1.0.0
curl -LO https://github.com/yejifeng/cfgmerge/releases/download/v${VERSION}/cfgmerge_${VERSION}_linux_amd64.tar.gz
tar -xzf cfgmerge_${VERSION}_linux_amd64.tar.gz cfgmerge
sudo install -m 0755 cfgmerge /usr/local/bin/cfgmerge
```
*(注：使用交互合并功能需确保系统已安装 `diff` 与 `sdiff`，FreeBSD/主流 Linux 发行版通常默认自带；macOS 需安装 `diffutils`，`brew install diffutils`。)*

### 方式三：从源码构建
要求 Go 1.22+：
```bash
go install github.com/yejifeng/cfgmerge@latest
```

```bash
# 使用 Task（推荐）
task build          # 产物在 dist/cfgmerge

# 或直接用 go
go build -o cfgmerge .
```

## 使用

```bash
cfgmerge [options] <staged_dir> [dest_root]
```

- `<staged_dir>`：暂存目录，其内部目录结构对应目标机的绝对路径（如 `staged/etc/ssh/sshd_config` → `/etc/ssh/sshd_config`）
- `[dest_root]`：目标根目录，默认 `/`

`<staged_dir>` 与 `<dest_root>` 必须已存在且为目录，否则直接报错退出；备份基目录无需预建（首次备份时自动以 `0700` 创建）。

选项：

| 选项 | 说明 |
| --- | --- |
| `-b`, `--backup-dir` | 指定隔离备份基目录（默认 `/var/backups/cfgmerge`） |
| `-n`, `--dry-run` | 预览模式：只显示新增/有差异的文件及统计，不修改任何文件 |
| `-v`, `--version` | 打印版本信息 |

典型工作流：把配置仓库同步到服务器后，以 root 运行：

```bash
cfgmerge /opt/my-configs                        # 合并到 /
cfgmerge /opt/my-configs /                      # 等价写法
cfgmerge -n /opt/my-configs /home/test/chroot   # 先预览
cfgmerge -b /tmp/cfgmerge-bak /opt/my-configs /home/test/chroot  # 指定自定义备份基目录
```

交互动作：

- **新文件**：`[i]nstall` 安装 / `[s]kip` 跳过 / `[q]uit` 退出
- **内容有差异**：`[i]nstall` 覆盖安装 / `[m]erge` 进入 sdiff 合并 / `[d]iff` 再次查看 diff / `[s]kip` / `[q]uit`
- **二进制文件有差异**：`[i]nstall` 覆盖安装 / `[h]ash` 再次显示哈希对比 / `[s]kip` / `[q]uit`

所有提示在输入流关闭（EOF，例如被脚本以 `< /dev/null` 非交互调用）时会明确报错中止，绝不静默跳过或安装任何文件。`diff` / `sdiff` 命令缺失、安全校验不通过或异常退出时同样会给出明确错误。

## 构建 / 测试 / 发布

项目使用 [Task](https://taskfile.dev) 管理任务（见 `Taskfile.yml`）：

```bash
task fmt       # gofmt 格式化
task lint      # go vet + golangci-lint（如已安装）
task test      # 运行单元与端到端测试
task build     # 构建当前平台二进制
task release   # 交叉编译 FreeBSD/Linux/macOS × amd64/arm64 共 6 个静态二进制，并生成 SHA256SUMS
task deploy HOST=root@server1   # 构建 FreeBSD amd64 并 scp 到服务器 /usr/local/sbin/
task clean     # 清理 dist/
```

版本信息（`cfgmerge --version`）通过 ldflags 在构建时注入（`git describe` + commit + 构建时间）。

## 备份与回滚

每次覆盖已有文件时，原始文件会按目标绝对路径保存在隔离备份基目录的纳秒精度时间戳（附带随机后缀）子目录中（默认基目录为 `/var/backups/cfgmerge`；同一秒内的多次运行也不会互相覆盖）：

```text
/var/backups/cfgmerge/20261208_153000.123456789-a1b2c3d4/etc/ssh/sshd_config
```

若指定了非 `/` 的 `dest_root`（如 `/home/test/chroot`），备份路径会落在 `<backup_base>/runs/<时间戳-随机后缀>/home/test/chroot/...` 下。

回滚时把对应文件复制回原位置即可。符号链接备份时会保留链接关系本身，并在同名 `.content` 文件（如 `localtime.content`）中额外保存链接目标当时的内容快照（上限由 `maxSymlinkSnapBytes` 控制，权限 `0600`），确保回滚数据不随目标文件日后的变化而失真。

## 测试

```bash
go test -race -cover ./...
```

测试覆盖：文件/符号链接内容比较（含悬空链接、目录链接与特殊文件）、符号链接快照与超限大小拦截、新文件安装、覆盖时备份与常规权限保留/特权位剥离、路径与符号链接目录穿越拦截、终端控制字符/BiDi 过滤与清洗、原子替换与临时文件清理、交互式动作分支、CLI 端到端（`--dry-run` / `--version` / 无变更检查）与 EOF 中止子进程行为，以及 `diff` / `sdiff` 缺失或异常退出时的错误上报。

## 日常使用流程

1. **从本地推送配置至服务器临时目录**：
   ```sh
   rsync -avz --delete --exclude='.git' ./server1/ root@server1:/tmp/staged_cfg/
   ```
2. **执行 Dry-run 批量预览所有新增与差异（不修改任何文件）**：
   ```sh
   cfgmerge --dry-run /tmp/staged_cfg /
   # 或使用短参数
   cfgmerge -n /tmp/staged_cfg /
   ```
3. **确认无误后正式交互合并**：
   ```sh
   cfgmerge /tmp/staged_cfg /
   ```
4. **沙盒目录演练测试**（指定第二个参数为测试目标根目录，必要时配合 `-b` 隔离演练备份）：
   ```sh
   cfgmerge -b /tmp/test_backups /tmp/staged_cfg /tmp/test_root
   ```

## 适用平台

FreeBSD / Linux / macOS（amd64、arm64）。元数据保留（uid/gid）与终端控制依赖 Unix 文件与 `termios`/`ioctl` 语义，不适合 Windows。