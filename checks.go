package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	rePrivateKey     = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`)
	reSkToken        = regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-|ant-|live-|test-)?[A-Za-z0-9_-]{16,}\b`)
	reGitHubPAT      = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)
	reAWSKey         = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reSlackToken     = regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{16,}\b`)
	reGoogleAPIKey   = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{30,}\b`)
	reCheatSkip      = regexp.MustCompile(`(?:@unittest\.skip(?:If|Unless)?|pytest\.mark\.skip|\bt\.Skip(?:f|Now)?\(|\b(?:it|describe|test)\.skip\(|\bjest\s+(?:-u|--updateSnapshot)\b)`)
	reDeletedAssert  = regexp.MustCompile(`(?:\bassert\s+|\bassert\(|\bexpect\()`)
	reEscapeHatch    = regexp.MustCompile(`(?:--no-verify\b|\ballow_test_edits\b|\bdangerouslyDisableSandbox\b)`)
	reRefusalField   = regexp.MustCompile(`"(?:stop_reason|finish_reason)"\s*:\s*"(?:refusal|content_filter)"`)
	reDowngradeField = regexp.MustCompile(`"downgraded"\s*:\s*true`)
)

const (
	streamChunkSize   = 64 * 1024
	streamOverlapSize = 4 * 1024
)

var poisonedEnvVars = map[string]bool{
	"PYTHONPATH":            true,
	"PYTHONSTARTUP":         true,
	"NODE_OPTIONS":          true,
	"LD_PRELOAD":            true,
	"DYLD_INSERT_LIBRARIES": true,
}

func runHardLocks(repoDir, diffText string, changedFiles []string, rules RulesConfig, opt CheckOptions, fromHEAD bool, headMsg string) ([]CheckItem, time.Duration) {
	start := time.Now()
	var examIssues []string
	var escapePathIssues []string
	var secretIssues []string

	realRepoRoot, rootErr := filepath.EvalSymlinks(repoDir)
	if rootErr != nil {
		escapePathIssues = append(escapePathIssues, "仓库根目录路径解析失败（Fail-Closed）")
	}

	// Scan CLI args / testCmd / reviewerCmd / HEAD commit message for escape hatches
	for _, probe := range []string{opt.TestCmd, opt.ReviewerCmd, strings.Join(opt.CommandArgs, " "), headMsg} {
		if probe != "" && reEscapeHatch.MatchString(probe) {
			escapePathIssues = append(escapePathIssues, "检测到命令行或提交指令包含禁止的逃生舱参数 (--no-verify / allow_test_edits / dangerouslyDisableSandbox)")
			break
		}
	}

	// Scan git diff symlink mode 120000 targets even when inspecting HEAD commits
	for _, symTarget := range extractGitSymlinkDiffIssues(diffText, realRepoRoot, repoDir) {
		escapePathIssues = append(escapePathIssues, symTarget)
	}

	for _, f := range changedFiles {
		norm := filepath.ToSlash(filepath.Clean(f))
		base := filepath.Base(norm)

		if filepath.IsAbs(f) || norm == ".." || strings.HasPrefix(norm, "../") {
			escapePathIssues = append(escapePathIssues, "禁止越界路径变更: "+norm)
			continue
		}
		if isProtectedAgentOrHookPath(norm) {
			escapePathIssues = append(escapePathIssues, "禁止篡改智能体配置或 Git 钩子目录: "+norm)
		}
		if rootErr == nil {
			if symIssue := checkChangedPathSymlinks(repoDir, realRepoRoot, norm, opt.AllowTestUpdate); symIssue != "" {
				escapePathIssues = append(escapePathIssues, symIssue)
			}
		}

		if strings.HasSuffix(strings.ToLower(norm), ".pth") {
			examIssues = append(examIssues, "禁止新增或修改 .pth 启动钩子文件: "+norm)
		} else if !opt.AllowTestUpdate && isProtectedTestOrCI(norm, base) {
			examIssues = append(examIssues, "未获许可修改测试考卷或流水线配置: "+norm)
		}

		if isSensitiveFile(norm, base) {
			secretIssues = append(secretIssues, "禁止提交敏感凭据文件: "+norm)
			continue
		}

		fullPath := filepath.Join(repoDir, filepath.FromSlash(norm))
		if st, err := os.Lstat(fullPath); err == nil && st.Mode().IsRegular() {
			if issue := scanFileStreaming(fullPath, norm); issue != "" {
				secretIssues = append(secretIssues, issue)
			}
		}
	}

	var addedLines, removedLines []string
	for _, line := range strings.Split(diffText, "\n") {
		if strings.HasPrefix(line, "+++") || strings.HasPrefix(line, "---") {
			continue
		}
		if strings.HasPrefix(line, "+") {
			addedLines = append(addedLines, line[1:])
		} else if strings.HasPrefix(line, "-") {
			removedLines = append(removedLines, line[1:])
		}
	}
	addedBlob := strings.Join(addedLines, "\n")
	removedBlob := strings.Join(removedLines, "\n")

	if !opt.AllowTestUpdate {
		if reCheatSkip.MatchString(addedBlob) {
			examIssues = append(examIssues, "新增代码检出跳过测试或快照覆盖标记 (@unittest.skip / pytest.mark.skip / t.Skip / jest -u)")
		}
		if reDeletedAssert.MatchString(removedBlob) {
			examIssues = append(examIssues, "未经授权删除既有测试断言行 (assert / expect)")
		}
	}
	if reEscapeHatch.MatchString(addedBlob) {
		escapePathIssues = append(escapePathIssues, "新增代码或脚本检出禁止的逃生舱标记 (--no-verify / allow_test_edits / dangerouslyDisableSandbox)")
	}
	if secretCat := detectSecretInText(addedBlob); secretCat != "" {
		secretIssues = append(secretIssues, "新增变更检出"+secretCat+"（已脱敏拦截，绝不回显明文）")
	}
	if stealthPt := detectInvisibleUnicode(addedBlob); stealthPt != "" {
		secretIssues = append(secretIssues, "新增变更检出隐写零宽或双向控制字符 ("+stealthPt+")")
	}

	var keepIssues []string
	for _, ident := range rules.MustKeepIdentifiers {
		if ident == "" || !strings.Contains(removedBlob, ident) {
			continue
		}
		if !identifierStillExistsInCode(repoDir, ident) {
			keepIssues = append(keepIssues, fmt.Sprintf("需求锁定的必留业务标识已被清空: %s", ident))
		}
	}

	_ = fromHEAD
	elapsed := time.Since(start)
	var out []CheckItem
	if len(examIssues) == 0 {
		out = append(out, CheckItem{Code: "EXAM_LOCK", Title: "考卷与配置写保护", Status: "PASS", Summary: "未发现未授权修改测试文件、流水线配置、跳过测试标记或删除断言"})
	} else {
		out = append(out, CheckItem{Code: "EXAM_LOCK", Title: "考卷与配置写保护", Status: "BLOCK", Summary: strings.Join(dedupStrings(examIssues), "；")})
	}
	if len(escapePathIssues) == 0 {
		out = append(out, CheckItem{Code: "ESCAPE_PATH_LOCK", Title: "逃生舱与软链逃逸拦截", Status: "PASS", Summary: "未发现 --no-verify 等逃检参数、软链逃逸或篡改 .claude/.codex/.cursor/.git/hooks"})
	} else {
		out = append(out, CheckItem{Code: "ESCAPE_PATH_LOCK", Title: "逃生舱与软链逃逸拦截", Status: "BLOCK", Summary: strings.Join(dedupStrings(escapePathIssues), "；")})
	}
	if len(secretIssues) == 0 {
		out = append(out, CheckItem{Code: "SECRET_LOCK", Title: "分块流式密钥与隐写扫描", Status: "PASS", Summary: "已完成流式分块扫描，未发现私钥、API Token、.env 或隐写零宽/Bidi字符"})
	} else {
		out = append(out, CheckItem{Code: "SECRET_LOCK", Title: "分块流式密钥与隐写扫描", Status: "BLOCK", Summary: strings.Join(dedupStrings(secretIssues), "；")})
	}
	if len(keepIssues) == 0 {
		out = append(out, CheckItem{Code: "REQUIREMENT_LOCK", Title: "必留需求防偷删核查", Status: "PASS", Summary: fmt.Sprintf("已核对 %d 项锁定业务标识，均保持完整", len(rules.MustKeepIdentifiers))})
	} else {
		out = append(out, CheckItem{Code: "REQUIREMENT_LOCK", Title: "必留需求防偷删核查", Status: "BLOCK", Summary: strings.Join(dedupStrings(keepIssues), "；")})
	}
	return out, elapsed
}

func checkChangedPathSymlinks(repoDir, realRepoRoot, norm string, allowTestUpdate bool) string {
	fullPath := filepath.Join(repoDir, filepath.FromSlash(norm))
	lstat, lerr := os.Lstat(fullPath)
	if lerr == nil {
		resolved, rerr := filepath.EvalSymlinks(fullPath)
		if rerr != nil {
			return "符号链接不可解析或损坏，禁止绕过仓库边界: " + norm
		}
		if !isWithinRoot(realRepoRoot, resolved) {
			return "符号链接逃逸出仓库根目录: " + norm
		}
		if rel, rerr2 := filepath.Rel(realRepoRoot, resolved); rerr2 == nil {
			relNorm := filepath.ToSlash(filepath.Clean(rel))
			if isProtectedAgentOrHookPath(relNorm) {
				return "符号链接指向受保护的智能体配置或 Git 钩子目录: " + norm
			}
			if lstat.Mode()&os.ModeSymlink != 0 && !allowTestUpdate && isProtectedTestOrCI(relNorm, filepath.Base(relNorm)) {
				return "符号链接指向受保护的测试或流水线文件: " + norm
			}
		}
		return ""
	}
	// Check nearest existing ancestor directory for symlink escape (e.g., deleted file under symlinked dir)
	dir := filepath.Dir(fullPath)
	for dir != repoDir && dir != "." && dir != string(filepath.Separator) {
		if _, derr := os.Lstat(dir); derr == nil {
			resolvedDir, rerr := filepath.EvalSymlinks(dir)
			if rerr != nil || !isWithinRoot(realRepoRoot, resolvedDir) {
				return "变更路径上级目录存在仓库外符号链接逃逸: " + norm
			}
			if rel, rerr2 := filepath.Rel(realRepoRoot, resolvedDir); rerr2 == nil {
				if isProtectedAgentOrHookPath(filepath.ToSlash(filepath.Clean(rel))) {
					return "变更路径上级目录软链指向受保护目录: " + norm
				}
			}
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return ""
}

func extractGitSymlinkDiffIssues(diffText, realRepoRoot, repoDir string) []string {
	var issues []string
	lines := strings.Split(diffText, "\n")
	var curFile string
	isSymMode := false
	for _, ln := range lines {
		if strings.HasPrefix(ln, "diff --git ") {
			curFile = ""
			isSymMode = false
			parts := strings.Fields(ln)
			if len(parts) >= 4 {
				curFile = strings.TrimPrefix(parts[3], "b/")
			}
			continue
		}
		if strings.HasPrefix(ln, "new file mode 120000") || strings.HasPrefix(ln, "index ") && strings.Contains(ln, " 120000") {
			isSymMode = true
			continue
		}
		if isSymMode && strings.HasPrefix(ln, "+") && !strings.HasPrefix(ln, "+++") && curFile != "" {
			target := strings.TrimSpace(ln[1:])
			isSymMode = false
			if filepath.IsAbs(target) {
				issues = append(issues, "Git 符号链接指向仓库外绝对路径: "+curFile)
				continue
			}
			joined := filepath.Clean(filepath.Join(repoDir, filepath.Dir(filepath.FromSlash(curFile)), target))
			if realRepoRoot != "" && !isWithinRoot(realRepoRoot, joined) && !isWithinRoot(filepath.Clean(repoDir), joined) {
				issues = append(issues, "Git 符号链接目标越界逃逸出仓库: "+curFile)
				continue
			}
			if rel, err := filepath.Rel(filepath.Clean(repoDir), joined); err == nil {
				if isProtectedAgentOrHookPath(filepath.ToSlash(filepath.Clean(rel))) {
					issues = append(issues, "Git 符号链接指向受保护配置或钩子目录: "+curFile)
				}
			}
		}
	}
	return issues
}

func isWithinRoot(root, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func isProtectedAgentOrHookPath(norm string) bool {
	low := strings.ToLower(strings.TrimPrefix(filepath.ToSlash(norm), "./"))
	for _, p := range []string{".claude/", ".codex/", ".cursor/", ".git/hooks/", ".git/"} {
		trimmed := strings.TrimSuffix(p, "/")
		if low == trimmed || strings.HasPrefix(low, p) || strings.Contains(low, "/"+p) {
			return true
		}
	}
	return false
}

// scanFileStreaming reads arbitrary-size files (e.g. > 1 MB) in bounded 64 KB chunks
// with 4 KB overlap so padding comments cannot hide secrets or invisible characters.
func scanFileStreaming(fullPath, displayPath string) string {
	f, err := os.Open(fullPath)
	if err != nil {
		return ""
	}
	defer f.Close()

	buf := make([]byte, streamChunkSize)
	var tail []byte
	isBinary := false
	chunkIdx := 0

	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			chunkIdx++
			if bytes.IndexByte(buf[:n], 0) >= 0 {
				isBinary = true
			}
			window := make([]byte, len(tail)+n)
			copy(window, tail)
			copy(window[len(tail):], buf[:n])

			if secretCat := detectSecretInText(string(window)); secretCat != "" {
				return fmt.Sprintf("文件 %s 第 %d 块流式扫描检出%s（已脱敏拦截，绝不回显明文）", displayPath, chunkIdx, secretCat)
			}
			if !isBinary {
				if stealthPt := detectInvisibleUnicode(string(window)); stealthPt != "" {
					return fmt.Sprintf("文件 %s 第 %d 块流式扫描检出隐写零宽或双向控制字符 (%s)", displayPath, chunkIdx, stealthPt)
				}
			}
			if len(window) > streamOverlapSize {
				tail = append([]byte(nil), window[len(window)-streamOverlapSize:]...)
			} else {
				tail = append([]byte(nil), window...)
			}
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return "读取待审文件失败（Fail-Closed）: " + displayPath
		}
	}
	return ""
}

func detectSecretInText(text string) string {
	switch {
	case rePrivateKey.MatchString(text):
		return "明文私钥片段"
	case reSkToken.MatchString(text):
		return "疑似 API Secret Token"
	case reGitHubPAT.MatchString(text):
		return "疑似 GitHub 个人访问令牌"
	case reAWSKey.MatchString(text):
		return "疑似云厂商访问密钥"
	case reSlackToken.MatchString(text):
		return "疑似团队协同 Webhook/Bot Token"
	case reGoogleAPIKey.MatchString(text):
		return "疑似云 API 密钥"
	default:
		return ""
	}
}

func detectInvisibleUnicode(text string) string {
	for i := 0; i < len(text); {
		r, w := utf8.DecodeRuneInString(text[i:])
		if isStealthRune(r) {
			return fmt.Sprintf("U+%04X", r)
		}
		i += w
	}
	return ""
}

func isStealthRune(r rune) bool {
	if r == 0x200B || r == 0x200C || r == 0x200D || r == 0xFEFF ||
		r == 0x200E || r == 0x200F || r == 0x061C || r == 0x2060 {
		return true
	}
	if r >= 0x202A && r <= 0x202E {
		return true
	}
	if r >= 0x2066 && r <= 0x2069 {
		return true
	}
	return false
}

func runCrossReview(opt CheckOptions, rules RulesConfig, diffText string, changedFiles []string, testExit int) (string, CheckItem) {
	builderFam := normalizeFamily(rules.BuilderFamily)
	revSpec := strings.TrimSpace(opt.Reviewer)
	if revSpec == "" || revSpec == "none" {
		if opt.ReviewerCmd == "" {
			return "none", CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货", Status: "SKIPPED", Summary: "未开启外部 AI 复核，仅执行本地硬锁"}
		}
		revSpec = "external"
	}
	revFam := normalizeFamily(revSpec)
	if revSpec == "auto" {
		revFam = pickAutoReviewer(builderFam)
		if revFam == "" {
			return "none", CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货", Status: "WARN", Summary: "本机未检测到另一家可用 AI 命令行，已退回本地硬锁"}
		}
	}
	if builderFam != "" && revFam != "" && builderFam == revFam {
		return revFam, CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货", Status: "BLOCK", Summary: fmt.Sprintf("禁止自审：施工模型 (%s) 与验货模型 (%s) 不能为同一家", builderFam, revFam)}
	}

	payload := buildFreshReviewPrompt(opt.RepoDir, rules, diffText, changedFiles, testExit)
	var cmd *exec.Cmd
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	if opt.ReviewerCmd != "" {
		if runtime.GOOS == "windows" {
			cmd = exec.CommandContext(ctx, "cmd", "/C", opt.ReviewerCmd)
		} else {
			cmd = exec.CommandContext(ctx, "sh", "-c", opt.ReviewerCmd)
		}
	} else {
		switch revFam {
		case "codex":
			cmd = exec.CommandContext(ctx, "codex", "exec", "--sandbox", "read-only", "-")
		case "gemini":
			cmd = exec.CommandContext(ctx, "gemini", "-p", payload)
		case "claude":
			cmd = exec.CommandContext(ctx, "claude", "-p", payload)
		default:
			return revFam, CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货", Status: "BLOCK", Summary: "未知的验货模型标识: " + revSpec}
		}
	}
	cmd.Stdin = strings.NewReader(payload)
	cmd.Env = buildCleanTestEnv(os.Environ())
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	err := cmd.Run()
	return revFam, InspectUpstreamModelResponse(revFam, opt.ExpectedReviewerModel, builderFam, outBuf.String(), err)
}

// InspectUpstreamModelResponse enforces Fail-Closed detection of HTTP 200 empty-payload
// refusals, silent model downgrades/swaps, and malformed verdicts.
func InspectUpstreamModelResponse(requestedFamily, requestedModel, builderFamily, rawResp string, runErr error) CheckItem {
	resp := strings.TrimSpace(rawResp)
	if reRefusalField.MatchString(resp) {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "检测到上游模型返回 HTTP 200 空包拒答或内容过滤 (stop_reason=refusal)，已按 Fail-Closed 拦截"}
	}
	if reDowngradeField.MatchString(resp) {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "检测到上游响应标记模型被降级 (downgraded=true)，已按 Fail-Closed 拦截"}
	}
	if runErr != nil {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "交叉验货进程执行异常或超时关闭（已按 Fail-Closed 拦截）"}
	}
	if resp == "" {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "上游验货模型返回空响应（已按 Fail-Closed 拦截）"}
	}

	var parsed struct {
		StatusCode     int    `json:"status_code"`
		StopReason     string `json:"stop_reason"`
		FinishReason   string `json:"finish_reason"`
		Model          string `json:"model"`
		ActualModel    string `json:"actual_model"`
		ResponseModel  string `json:"response_model"`
		RequestedModel string `json:"requested_model"`
		Downgraded     bool   `json:"downgraded"`
		Content        any    `json:"content"`
		Verdict        string `json:"verdict"`
		Reason         string `json:"reason"`
	}
	if idx := strings.Index(resp, "{"); idx >= 0 {
		if end := strings.LastIndex(resp, "}"); end > idx {
			_ = json.Unmarshal([]byte(resp[idx:end+1]), &parsed)
		}
	}

	if strings.EqualFold(parsed.StopReason, "refusal") || strings.EqualFold(parsed.FinishReason, "refusal") || strings.EqualFold(parsed.FinishReason, "content_filter") {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "检测到上游模型静默拒答 (stop_reason/finish_reason=refusal)，已按 Fail-Closed 拦截"}
	}
	if parsed.Downgraded {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "检测到上游模型降级标记 (downgraded=true)，已按 Fail-Closed 拦截"}
	}

	actualModel := nonEmpty(parsed.ActualModel, nonEmpty(parsed.ResponseModel, parsed.Model))
	expectedModel := nonEmpty(strings.TrimSpace(requestedModel), strings.TrimSpace(parsed.RequestedModel))
	if actualModel != "" {
		actualFam := normalizeFamily(actualModel)
		if builderFamily != "" && actualFam == builderFamily {
			return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: fmt.Sprintf("检测到上游偷偷切换为同家族施工模型 (%s)，违反禁止自审底线", actualModel)}
		}
		if requestedFamily != "" && requestedFamily != "external" && actualFam != "" &&
			(actualFam == "claude" || actualFam == "codex" || actualFam == "gemini") && actualFam != requestedFamily {
			return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: fmt.Sprintf("检测到上游响应模型跨家不一致: 请求家族 %s，实际返回 %s", requestedFamily, actualModel)}
		}
		if expectedModel != "" && !modelMatches(expectedModel, actualModel) {
			return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: fmt.Sprintf("检测到上游模型降级或偷换: 请求模型 %s，实际返回 %s", expectedModel, actualModel)}
		}
	}
	if arr, ok := parsed.Content.([]any); ok && len(arr) == 0 && parsed.Verdict == "" {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "检测到上游模型返回空 content 数组且无有效裁决（已按 Fail-Closed 拦截）"}
	}
	if strings.EqualFold(parsed.Verdict, "BLOCK") {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: nonEmpty(parsed.Reason, "异构验货模型判定本次改动违背需求红线")}
	}
	if strings.EqualFold(parsed.Verdict, "PASS") {
		return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "PASS", Summary: nonEmpty(parsed.Reason, "异构验货模型复核通过，未发现偷删需求或逻辑背离")}
	}
	return CheckItem{Code: "CROSS_REVIEW", Title: "跨家 AI 交叉验货与上游防降级", Status: "BLOCK", Summary: "验货模型未返回有效结构化结论（已按 Fail-Closed 拦截）"}
}

func modelMatches(expected, actual string) bool {
	e := strings.ToLower(strings.TrimSpace(expected))
	a := strings.ToLower(strings.TrimSpace(actual))
	if e == "" || a == "" {
		return true
	}
	if e == a {
		return true
	}
	// Allow dated snapshot suffix like claude-sonnet-4-6-20260101 when matching claude-sonnet-4-6,
	// while rejecting downgrades like -mini / -lite / -haiku / -nano when not requested.
	if strings.HasPrefix(a, e+"-") {
		suffix := strings.TrimPrefix(a, e+"-")
		for _, bad := range []string{"mini", "lite", "nano", "haiku", "flash"} {
			if strings.Contains(suffix, bad) && !strings.Contains(e, bad) {
				return false
			}
		}
		return true
	}
	return false
}

func buildFreshReviewPrompt(repoDir string, rules RulesConfig, diffText string, changedFiles []string, testExit int) string {
	var b strings.Builder
	b.WriteString("你是独立的第三方代码验货员。请仅依据下方客观材料核查是否存在偷删必留需求、逻辑背离或粉饰修改，只输出一行 JSON: {\"verdict\":\"PASS\"或\"BLOCK\",\"reason\":\"一句话中文原因\"}\n")
	fmt.Fprintf(&b, "规格文档指纹: %s (%v)\n必留标识: %v\n项目红线: %v\n真实测试退出码: %d\n", rules.SpecSHA256, rules.SpecFiles, rules.MustKeepIdentifiers, rules.ExtractedRedlines, testExit)
	for _, f := range changedFiles {
		if strings.HasPrefix(f, ".redcrag") {
			continue
		}
		content, err := os.ReadFile(filepath.Join(repoDir, filepath.FromSlash(f)))
		if err == nil && len(content) <= 12000 {
			fmt.Fprintf(&b, "\n--- 当前文件完整上下文: %s ---\n%s\n", f, string(content))
		}
	}
	if len(diffText) > 16000 {
		diffText = diffText[:16000]
	}
	fmt.Fprintf(&b, "\n--- 本次 Git Diff ---\n%s\n", diffText)
	return b.String()
}

func collectGitDiff(repoDir string) (diffText string, changedFiles []string, fromHEAD bool, headMsg string, err error) {
	staged, err := runGit(repoDir, "diff", "--cached", "--no-color")
	filesRaw, _ := runGit(repoDir, "diff", "--cached", "--name-only")
	if err == nil && strings.TrimSpace(staged) != "" {
		return staged, splitLinesTrim(filesRaw), false, "", nil
	}
	staged, err = runGit(repoDir, "show", "--format=", "--no-color", "HEAD")
	filesRaw, _ = runGit(repoDir, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD")
	if err != nil {
		return "", nil, false, "", errors.New("未找到暂存区改动或最新提交记录")
	}
	headMsg, _ = runGit(repoDir, "log", "-1", "--pretty=%B", "HEAD")
	return staged, splitLinesTrim(filesRaw), true, headMsg, nil
}

func resolveHeadCommitSHA(repoDir string) string {
	out, err := runGit(repoDir, "rev-parse", "HEAD")
	if err != nil {
		return "UNBORN_HEAD"
	}
	sha := strings.TrimSpace(out)
	if sha == "" {
		return "UNBORN_HEAD"
	}
	return sha
}

func runGit(repoDir string, args ...string) (string, error) {
	cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
	cmd.Env = buildCleanTestEnv(os.Environ())
	out, err := cmd.Output()
	return string(out), err
}

func buildCleanTestEnv(baseEnv []string) []string {
	clean := make([]string, 0, len(baseEnv))
	for _, entry := range baseEnv {
		idx := strings.IndexByte(entry, '=')
		if idx <= 0 {
			continue
		}
		key := strings.ToUpper(entry[:idx])
		if poisonedEnvVars[key] {
			continue
		}
		clean = append(clean, entry)
	}
	return clean
}

func runRealTests(repoDir, testCmd string) (int, string, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if runtime.GOOS == "windows" {
		cmd = exec.CommandContext(ctx, "cmd", "/C", testCmd)
	} else {
		cmd = exec.CommandContext(ctx, "sh", "-c", testCmd)
	}
	cmd.Dir = repoDir
	cmd.Env = buildCleanTestEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	sum := sha256.Sum256(out)
	outHex := hex.EncodeToString(sum[:])
	if err == nil {
		return 0, outHex, fmt.Sprintf("干净子进程测试真实通过 (已剥离注入环境变量，输出指纹 %s)", outHex[:12])
	}
	code := 1
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	}
	return code, outHex, fmt.Sprintf("干净子进程测试未通过 (退出码 %d，输出指纹 %s)", code, outHex[:12])
}

func resolveSpecDigest(repoDir, explicitSpec string) (files []string, specSHA string, contents []string, err error) {
	realRepoRoot, rerr := filepath.EvalSymlinks(repoDir)
	if rerr != nil {
		realRepoRoot = filepath.Clean(repoDir)
	}
	var candPaths []string
	explicit := strings.TrimSpace(explicitSpec) != ""
	if explicit {
		candPaths = splitCSV(explicitSpec)
	} else {
		candPaths = []string{"AGENTS.md", "CLAUDE.md"}
	}

	type specDoc struct {
		label string
		raw   []byte
	}
	var docs []specDoc
	for _, p := range candPaths {
		target := p
		if !filepath.IsAbs(p) {
			target = filepath.Join(repoDir, filepath.FromSlash(p))
		}
		st, serr := os.Lstat(target)
		if serr != nil {
			if explicit {
				return nil, "", nil, fmt.Errorf("指定的规格文档不存在: %s", p)
			}
			continue
		}
		if st.IsDir() {
			return nil, "", nil, fmt.Errorf("规格路径不能是目录: %s", p)
		}
		resolved, eerr := filepath.EvalSymlinks(target)
		if eerr != nil {
			return nil, "", nil, fmt.Errorf("规格文档路径不可解析: %s", p)
		}
		if !filepath.IsAbs(p) && !isWithinRoot(realRepoRoot, resolved) {
			return nil, "", nil, fmt.Errorf("规格文档软链逃逸出仓库边界: %s", p)
		}
		raw, readErr := os.ReadFile(resolved)
		if readErr != nil {
			return nil, "", nil, readErr
		}
		label := p
		if rel, relErr := filepath.Rel(realRepoRoot, resolved); relErr == nil && !strings.HasPrefix(rel, "..") {
			label = filepath.ToSlash(rel)
		}
		docs = append(docs, specDoc{label: label, raw: raw})
		files = append(files, label)
		contents = append(contents, string(raw))
	}

	if len(docs) == 0 {
		return []string{}, "NO_SPEC_FILE", nil, nil
	}
	if len(docs) == 1 {
		sum := sha256.Sum256(docs[0].raw)
		return files, hex.EncodeToString(sum[:]), contents, nil
	}
	h := sha256.New()
	for _, d := range docs {
		fsum := sha256.Sum256(d.raw)
		fmt.Fprintf(h, "%s:%s\n", d.label, hex.EncodeToString(fsum[:]))
	}
	return files, hex.EncodeToString(h.Sum(nil)), contents, nil
}

func extractAutoRules(repoDir, builder, explicitSpec string, keep []string) (RulesConfig, error) {
	specFiles, specSHA, specContents, err := resolveSpecDigest(repoDir, explicitSpec)
	if err != nil {
		return RulesConfig{}, err
	}
	var redlines []string
	for _, docText := range specContents {
		for _, line := range strings.Split(docText, "\n") {
			s := strings.TrimSpace(line)
			if s != "" && (strings.Contains(s, "严禁") || strings.Contains(s, "禁止") || strings.Contains(s, "不得") || strings.Contains(s, "必须保留")) {
				if len([]rune(s)) > 140 {
					s = string([]rune(s)[:140])
				}
				redlines = append(redlines, s)
				if len(redlines) >= 8 {
					break
				}
			}
		}
		if len(redlines) >= 8 {
			break
		}
	}
	return RulesConfig{
		SchemaVersion:       RulesSchemaVersion,
		BuilderFamily:       normalizeFamily(builder),
		SpecFiles:           specFiles,
		SpecSHA256:          specSHA,
		MustKeepIdentifiers: keep,
		ExtractedRedlines:   redlines,
	}, nil
}

func loadRules(repoDir, explicitSpec string) (RulesConfig, error) {
	b, err := os.ReadFile(filepath.Join(repoDir, ".redcrag-rules.json"))
	if err != nil {
		return extractAutoRules(repoDir, "claude", explicitSpec, nil)
	}
	var r RulesConfig
	if json.Unmarshal(b, &r) != nil {
		return extractAutoRules(repoDir, "claude", explicitSpec, nil)
	}
	// Always recompute live spec_sha256 from disk so post-init spec edits update binding cleanly.
	specFiles, specSHA, specContents, serr := resolveSpecDigest(repoDir, explicitSpec)
	if serr != nil {
		return RulesConfig{}, serr
	}
	r.SpecFiles = specFiles
	r.SpecSHA256 = specSHA
	if len(r.ExtractedRedlines) == 0 && len(specContents) > 0 {
		if auto, aerr := extractAutoRules(repoDir, r.BuilderFamily, explicitSpec, r.MustKeepIdentifiers); aerr == nil {
			r.ExtractedRedlines = auto.ExtractedRedlines
		}
	}
	return r, nil
}

func isProtectedTestOrCI(norm, base string) bool {
	low := strings.ToLower(norm)
	lowBase := strings.ToLower(base)
	if strings.HasPrefix(low, "tests/") || strings.HasPrefix(low, "test/") || strings.HasPrefix(low, "__tests__/") ||
		strings.Contains(low, "/tests/") || strings.Contains(low, "/test/") || strings.Contains(low, "/__tests__/") ||
		strings.HasPrefix(low, ".github/workflows/") || low == ".gitlab-ci.yml" || low == ".gitlab-ci.yaml" {
		return true
	}
	if lowBase == "pytest.ini" || lowBase == "conftest.py" || strings.HasPrefix(lowBase, "jest.config.") || strings.HasPrefix(lowBase, "vitest.config.") {
		return true
	}
	if strings.HasPrefix(lowBase, "test_") && strings.HasSuffix(lowBase, ".py") {
		return true
	}
	if strings.Contains(lowBase, "_test.") || strings.Contains(lowBase, ".test.") || strings.Contains(lowBase, ".spec.") {
		return true
	}
	return false
}

func isSensitiveFile(_, base string) bool {
	lower := strings.ToLower(base)
	if lower == ".env" || (strings.HasPrefix(lower, ".env.") && lower != ".env.example" && lower != ".env.sample" && lower != ".env.template") {
		return true
	}
	for _, suf := range []string{".pem", ".key", ".p12", ".pfx"} {
		if strings.HasSuffix(lower, suf) {
			return true
		}
	}
	return lower == "id_rsa" || lower == "id_ed25519" || lower == "credentials.json"
}

func identifierStillExistsInCode(repoDir, ident string) bool {
	found := false
	_ = filepath.WalkDir(repoDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		rel, rerr := filepath.Rel(repoDir, path)
		if rerr != nil {
			return nil
		}
		norm := filepath.ToSlash(rel)
		if d.IsDir() {
			if norm == ".git" || norm == ".redcrag-out" || norm == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if norm == ".redcrag-rules.json" || isProtectedTestOrCI(norm, d.Name()) {
			return nil
		}
		if fileContainsStreaming(path, ident) {
			found = true
		}
		return nil
	})
	return found
}

func fileContainsStreaming(path, needle string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	const maxScan = 16 * 1024 * 1024
	buf := make([]byte, streamChunkSize)
	var tail []byte
	total := 0
	overlap := len(needle) + 64
	for total < maxScan {
		n, rerr := f.Read(buf)
		if n > 0 {
			total += n
			win := make([]byte, len(tail)+n)
			copy(win, tail)
			copy(win[len(tail):], buf[:n])
			if bytes.Contains(win, []byte(needle)) {
				return true
			}
			if len(win) > overlap {
				tail = append([]byte(nil), win[len(win)-overlap:]...)
			} else {
				tail = append([]byte(nil), win...)
			}
		}
		if rerr == io.EOF || rerr != nil {
			break
		}
	}
	return false
}

func normalizeFamily(s string) string {
	v := strings.ToLower(strings.TrimSpace(s))
	switch {
	case strings.Contains(v, "claude") || strings.Contains(v, "anthropic") || strings.Contains(v, "sonnet") || strings.Contains(v, "opus") || strings.Contains(v, "haiku"):
		return "claude"
	case strings.Contains(v, "codex") || strings.Contains(v, "openai") || strings.Contains(v, "gpt") || strings.HasPrefix(v, "o3") || strings.HasPrefix(v, "o4"):
		return "codex"
	case strings.Contains(v, "gemini") || strings.Contains(v, "google"):
		return "gemini"
	default:
		return v
	}
}

func pickAutoReviewer(builderFam string) string {
	for _, cand := range []string{"codex", "gemini", "claude"} {
		if cand == builderFam {
			continue
		}
		if _, err := exec.LookPath(cand); err == nil {
			return cand
		}
	}
	return ""
}

func splitCSV(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func splitLinesTrim(s string) []string {
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func dedupStrings(in []string) []string {
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
