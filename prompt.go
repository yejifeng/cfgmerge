package main

import (
	"fmt"
	"os"
	"strings"
)

// promptResult 表示一次交互动作处理后的流转结果。
type promptResult int

const (
	promptContinue promptResult = iota // 当前文件停留在当前交互轮次（如刚看完 diff/hash 再次提示）
	promptNextFile                     // 结束当前文件处理，进入下一个条目
	promptAbort                        // 终止整个合并会话
)

// promptOption 定义交互提示中的动作选项，统一不同场景的交互循环与输入校验。
// handler 返回 (结果, handled)：handled 为 true 时以该结果结束循环，false 则继续等待输入（如重看 diff/hash）。
type promptOption struct {
	key     string
	handler func() (promptResult, bool)
}

// runPromptLoop 驱动标准交互菜单循环：匹配注册选项、处理跳过 (s/空行) 与退出 (q)，并对非法输入给出提示。
func runPromptLoop(prompt, invalidMsg string, session *termSession, options []promptOption) promptResult {
	for {
		ans := strings.ToLower(promptAction(prompt, session))
		matched := false
		for _, opt := range options {
			if ans == opt.key {
				matched = true
				if res, handled := opt.handler(); handled {
					return res
				}
				break
			}
		}
		if matched {
			continue
		}
		switch ans {
		case "s", "":
			fmt.Println("  -> Skipped")
			return promptNextFile
		case "q":
			session.cleanupPendingTmp()
			fmt.Println("Aborted.")
			return promptAbort
		default:
			fmt.Println(invalidMsg)
		}
	}
}

// runInstallAction 封装单次安装动作执行与统一错误输出。
func runInstallAction(srcFile, dstFile, destRoot, backupRoot, verb string, stripSpecialBits bool, expect installExpect) {
	if err := installFileWithOptions(srcFile, dstFile, destRoot, backupRoot, stripSpecialBits, expect); err != nil {
		fmt.Fprintf(os.Stderr, "  -> %s failed: %v\n", verb, err)
	}
}

// handleNewFilePrompt 处理新增文件的交互确认。
func handleNewFilePrompt(srcFile, dstFile, destRoot, backupRoot string, session *termSession) promptResult {
	expect := captureInstallExpect(srcFile)
	return runPromptLoop(
		"Action: [i]nstall new file  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, s, or q.",
		session,
		[]promptOption{
			newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, "Install", true, &expect),
		},
	)
}

// handleBinaryPrompt 处理二进制差异文件的交互确认与哈希重查。
func handleBinaryPrompt(srcFile, dstFile, destRoot, backupRoot string, session *termSession) promptResult {
	expect := captureInstallExpect(srcFile)
	return runPromptLoop(
		"Action: [i]nstall overwrite  [h]ash again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, h, s, or q.",
		session,
		[]promptOption{
			newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, "Update", true, &expect),
			{
				key: "h",
				handler: func() (promptResult, bool) {
					refreshBinaryReviewBinding(srcFile, dstFile, &expect)
					return promptContinue, false
				},
			},
		},
	)
}

// refreshBinaryReviewBinding 重新 Lstat / 哈希并展示当前内容，同时把审批绑定刷新为
// 与展示同源的元信息快照，使用户在 [h] 后确认的摘要即后续安装校验的指纹。
// 采集失败时保留旧绑定：旧绑定仍只放行最初审阅过的内容，避免退化为无绑定安装。
func refreshBinaryReviewBinding(srcFile, dstFile string, expect *installExpect) {
	var srcMeta *fileInspectMeta
	if info, err := os.Lstat(srcFile); err == nil {
		srcMeta = newFileInspectMeta(srcFile, info)
	}
	printBinaryComparisonWithMeta(dstFile, srcFile, nil, srcMeta)
	if refreshed := captureInstallExpectWithMeta(srcMeta); refreshed.bound {
		*expect = refreshed
	}
}

// previewAndConfirmMergedFile 展示合并后临时文件与目标文件的差异，并询问用户是否安装。
func previewAndConfirmMergedFile(dstFile, mergedTmp string, dryRun bool, session *termSession) bool {
	fmt.Println("--- Merged Result Preview ---")
	showColorDiff(dstFile, mergedTmp, !dryRun, session)
	if strings.ToLower(promptAction("Install merged file? [y/n] > ", session)) != "y" {
		session.cleanupPendingTmp()
		return false
	}
	return true
}

// installMergedTempFile 安装合并产物（默认剥离特权位）；若安装失败则脱离托管并保留临时文件便于重试。
// 合并产物位于 0700 会话临时目录且内容即用户预览确认的结果，无需再做审批绑定。
func installMergedTempFile(mergedTmp, dstFile, destRoot, backupRoot string, session *termSession) promptResult {
	if err := installFileWithOptions(mergedTmp, dstFile, destRoot, backupRoot, true, installExpect{}); err != nil {
		fmt.Fprintf(os.Stderr, "  -> Install failed: %v\n", err)
		modeStr := "0600"
		if info, sErr := os.Stat(mergedTmp); sErr == nil {
			modeStr = modeOctal(info.Mode())
		}
		fmt.Printf("  -> Merged file kept for retry (mode %s): %s\n", modeStr, mergedTmp)
		session.detachPendingTmp()
		return promptNextFile
	}
	session.cleanupPendingTmp()
	return promptNextFile
}

// handleMergeAction 编排交互式 sdiff 合并、结果预览确认与安装流程。
func handleMergeAction(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *termSession) (promptResult, bool) {
	mergedTmp, ok := runSdiffMerge(dstFile, srcFile, session)
	if !ok {
		return promptContinue, false
	}
	if !previewAndConfirmMergedFile(dstFile, mergedTmp, dryRun, session) {
		return promptContinue, false
	}
	return installMergedTempFile(mergedTmp, dstFile, destRoot, backupRoot, session), true
}

// handleTextDiffPrompt 处理文本差异文件的交互动作（覆盖、sdiff 合并、重看 diff、跳过、退出）。
func handleTextDiffPrompt(srcFile, dstFile, destRoot, backupRoot string, dryRun bool, session *termSession) promptResult {
	expect := captureInstallExpect(srcFile)
	return runPromptLoop(
		"Action: [i]nstall overwrite  [m]erge (sdiff)  [d]iff again  [s]kip  [q]uit > ",
		"Invalid input. Please enter i, m, d, s, or q.",
		session,
		[]promptOption{
			newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, "Update", true, &expect),
			{
				key: "m",
				handler: func() (promptResult, bool) {
					return handleMergeAction(srcFile, dstFile, destRoot, backupRoot, dryRun, session)
				},
			},
			{
				key: "d",
				handler: func() (promptResult, bool) {
					showColorDiff(dstFile, srcFile, !dryRun, session)
					return promptContinue, false
				},
			},
		},
	)
}

// newInstallPromptOption 构造触发文件安装并在完成后推进至下一条目的交互选项。
// expect 指向调用方在菜单展示时采集的审批绑定，重查类动作（如 [h]）可经该指针刷新指纹。
func newInstallPromptOption(srcFile, dstFile, destRoot, backupRoot, verb string, stripSpecialBits bool, expect *installExpect) promptOption {
	return promptOption{
		key: "i",
		handler: func() (promptResult, bool) {
			runInstallAction(srcFile, dstFile, destRoot, backupRoot, verb, stripSpecialBits, *expect)
			return promptNextFile, true
		},
	}
}

// printEntryBanner 输出条目分隔头、着色状态标签与目标路径。
func printEntryBanner(pager *linePager, color, tag, dstFile string) {
	pager.Println("==================================================================")
	pager.Println(fmt.Sprintf("%s%s%s %s", color, tag, colorReset, dstFile))
	pager.Println("------------------------------------------------------------------")
}
