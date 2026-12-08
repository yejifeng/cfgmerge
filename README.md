# cfgmerge

一个交互式配置文件合并/部署工具，用 Go 编写。它将一个"暂存目录"（staged directory，通常是你维护的服务器配置 Git 仓库）中的文件，逐一与目标根目录（默认 `/`）下的对应文件进行比对，并以交互方式完成安装、覆盖或并排合并。特别适合 FreeBSD/Linux 服务器上管理 `/etc` 等系统配置的场景。

## 特性

- **逐文件交互式处理**：对每个文件给出清晰的 `[NEW FILE]` / `[DIFF DETECTED]` / `[BINARY DIFF DETECTED]` 提示和彩色 diff（二进制文件显示双方 size + sha256 对比），由你决定安装、跳过或退出
- **sdiff 交互式合并**：目标文件与暂存文件都有改动时，可调用 `sdiff` 做并排合并（`l` 保留服务器版本、`r` 采用暂存版本、`eb` 手工编辑），合并结果先预览再确认安装；合并结果安装失败时会保留临时文件并打印重试路径
- **自动备份**：覆盖已有文件前，原文件（含符号链接）会备份到目标根目录下的 `var/backups/cfgmerge/<时间戳>/`（默认 `dest_root=/` 时即 `/var/backups/cfgmerge/<时间戳>/`），并保留目标机的绝对路径结构
- **原子安装**：先写入同目录临时文件再原子重命名（`os.Rename`），磁盘写满或中途中断都不会破坏目标文件；覆盖符号链接时替换链接本身，绝不写穿到链接指向的目标文件
- **保留原文件元数据**：覆盖已有文件时保留其原有的权限位（含 setuid/setgid/sticky）和 uid/gid（例如不会把 `sshd_config` 的 `0600` 改掉）；新安装的文件在以 root 运行时归 `root:root`
- **符号链接支持**：正确比较、安装和备份符号链接；备份时额外把链接目标的内容快照到同名 `.content` 文件
- **特殊文件防护**：目录、FIFO、设备等特殊文件不会被读取比较、安装或备份（明确报错拒绝，不会因读取无写者的 FIFO 而阻塞）
- **dry-run 预览**：`--dry-run` / `-n` 只查看差异和统计，不写盘、不备份
- **终端感知输出**：stdout 重定向到管道或文件时自动关闭 ANSI 颜色码
- **零依赖**：仅使用 Go 标准库，静态编译（CGO_ENABLED=0），依赖系统自带的 `diff` / `sdiff` 命令
- **跳过噪声文件**：自动忽略暂存目录中的 VCS 元数据目录（`.git/`、`.svn/`、`.hg/`、`CVS/`）以及 `.DS_Store`、`.gitignore`、`.gitattributes`、`.gitmodules` 文件

## 安装

要求 Go 1.24+（构建）以及系统命令 `diff`、`sdiff`（合并功能；macOS 需安装 `diffutils`，`brew install diffutils`）。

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

选项：

| 选项 | 说明 |
| --- | --- |
| `--dry-run`, `-n` | 预览模式：只显示新增/有差异的文件及统计，不修改任何文件 |
| `--version`, `-v` | 打印版本信息 |

典型工作流：把配置仓库同步到服务器后，以 root 运行：

```bash
cfgmerge /opt/my-configs          # 合并到 /
cfgmerge /opt/my-configs /        # 等价写法
cfgmerge -n /opt/my-configs /home/test/chroot   # 先预览
```

交互动作：

- **新文件**：`[i]nstall` 安装 / `[s]kip` 跳过 / `[q]uit` 退出
- **内容有差异**：`[i]nstall` 覆盖安装 / `[m]erge` 进入 sdiff 合并 / `[d]iff` 再次查看 diff / `[s]kip` / `[q]uit`
- **二进制文件有差异**：`[i]nstall` 覆盖安装 / `[h]ash` 再次显示哈希对比 / `[s]kip` / `[q]uit`

所有提示在输入流关闭（EOF，例如被脚本以 `< /dev/null` 非交互调用）时会明确报错中止，绝不静默跳过或安装任何文件。`diff` / `sdiff` 命令缺失或异常退出时同样会给出明确错误。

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

每次覆盖已有文件时，原始文件会按目标绝对路径保存在目标根目录下的纳秒精度时间戳目录中（默认 `dest_root=/` 时位于 `/var/backups/cfgmerge`；沙盒演练时备份随沙盒目录走；纳秒精度避免同一秒内的两次运行互相覆盖备份）：

```
/var/backups/cfgmerge/20261208_153000.123456789/etc/ssh/sshd_config
```

回滚时把对应文件复制回原位置即可。符号链接备份时会保留链接关系本身，并在同名 `.content` 文件（如 `localtime.content`）中额外保存链接目标当时的内容快照，确保回滚数据不随目标文件日后的变化而失真。

## 测试

```bash
go test -v ./...
```

测试覆盖：文件/符号链接内容比较（含悬空链接与特殊文件）、新文件安装、覆盖时备份与权限（含 setuid）保留、原子替换无残留临时文件、`--dry-run` / `--version` / 交互式安装（skip 与 install 两轮真实 CLI 运行，校验备份落点与 0600 保留）的端到端行为、`diff` / `sdiff` 缺失或异常退出时的错误上报。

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
4. **沙盒目录演练测试**（指定第二个参数为测试目标根目录）：
   ```sh
   cfgmerge /tmp/staged_cfg /tmp/test_root
   ```




## 适用平台

FreeBSD / Linux / macOS（amd64、arm64）。元数据保留（uid/gid）依赖 Unix 文件语义，不适合 Windows。
