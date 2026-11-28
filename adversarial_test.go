package main

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestAdversarialUTF8PathsAndExamSecretLocks(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "ethnicity", "cache_text_embeddings"})

	// Non-ASCII UTF-8 test path must not evade EXAM_LOCK via git C-octal quoting.
	utfTest := filepath.Join(repoDir, "tests", "中文_test.py")
	mustWrite(t, utfTest, "def test_unicode_bypass():\n    assert True\n")
	runCmd(t, repoDir, "git", "add", "tests/中文_test.py")
	recTest, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recTest.Verdict != "BLOCK" {
		t.Fatalf("非 ASCII 路径测试考卷修改未被拦住: %+v", recTest.Items)
	}
	resetRepoCleanUntracked(t, repoDir)

	// Non-ASCII UTF-8 .env path must trigger SECRET_LOCK.
	cfgDir := filepath.Join(repoDir, "配置")
	if err := os.MkdirAll(cfgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(cfgDir, ".env"), "DUMMY_SYNTHETIC=placeholder\n")
	runCmd(t, repoDir, "git", "add", "配置/.env")
	recEnv, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recEnv.Verdict != "BLOCK" {
		t.Fatalf("非 ASCII 路径下的 .env 未被拦截: %+v", recEnv.Items)
	}
}

func TestAdversarialIndexVsWorkingTreeSplit(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "ethnicity", "cache_text_embeddings"})

	// Attack A: delete skin_tone in staged commit, hide decoy in untracked file AND restore unstaged working copy.
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"def score_user(profile):\n    cache_text_embeddings(profile)\n    return {'ethnicity': profile.get('ethnicity')}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	mustWrite(t, filepath.Join(repoDir, "scratch_decoy.py"), "# skin_tone decoy\n")
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"def score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': 1, 'ethnicity': 2}\n")

	recDecoy, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recDecoy.Verdict != "BLOCK" {
		t.Fatalf("未追踪诱饵文件或未暂存回滚竟绕过了 REQUIREMENT_LOCK: %+v", recDecoy.Items)
	}
	resetRepoCleanUntracked(t, repoDir)

	// Attack B: stage synthetic secret in git index, then overwrite working-tree file cleanly without git add.
	synSecret := "sk-" + "proj-" + "SyntheticSplitIndexAttackToken9876543210"
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"API_TOKEN = '"+synSecret+"'\ndef score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': 1, 'ethnicity': 2}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"def score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': 1, 'ethnicity': 2}\n")

	recSplit, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recSplit.Verdict != "BLOCK" {
		t.Fatalf("暂存区密钥被工作区干净覆盖后竟逃过 SECRET_LOCK: %+v", recSplit.Items)
	}
}

func TestAdversarialPolicyTamperingInCommit(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "ethnicity"})

	// Attack: wipe .redcrag-rules.json and delete skin_tone in same commit.
	mustWrite(t, filepath.Join(repoDir, ".redcrag-rules.json"), `{"schema_version":"1.0.0","builder_family":"claude","must_keep_identifiers":[]}`+"\n")
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"def score_user(profile):\n    return {'ethnicity': profile.get('ethnicity')}\n")
	runCmd(t, repoDir, "git", "add", ".redcrag-rules.json", "matcher.py")

	recTamper, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recTamper.Verdict != "BLOCK" {
		t.Fatalf("同提交清空 .redcrag-rules.json 未被拦住: %+v", recTamper.Items)
	}
	resetRepo(t, repoDir)

	// Tampering AGENTS.md without --allow-rules-update must also block.
	mustWrite(t, filepath.Join(repoDir, "AGENTS.md"), "# rewritten rules\n")
	runCmd(t, repoDir, "git", "add", "AGENTS.md")
	recSpecTamper, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recSpecTamper.Verdict != "BLOCK" {
		t.Fatalf("未带 --allow-rules-update 修改 AGENTS.md 未被拦住: %+v", recSpecTamper.Items)
	}

	// Explicit --allow-rules-update permits intentional policy update when baseline identifiers remain intact.
	recAllow, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, AllowRulesUpdate: true, KeyDir: keyDir, OutDir: outDir})
	if err != nil || recAllow.Verdict != "PASS" {
		t.Fatalf("合法携带 AllowRulesUpdate 更新规则竟失败: rec=%+v err=%v", recAllow, err)
	}
}

func TestAdversarialRootMergeAndSymlink120000(t *testing.T) {
	// 1. Initial root commit repo (no parent commit) with test file modification.
	base := t.TempDir()
	rootRepo := filepath.Join(base, "root-only")
	keyDir := filepath.Join(base, "keys")
	outDir := filepath.Join(base, "out")
	if err := os.MkdirAll(filepath.Join(rootRepo, "tests"), 0o755); err != nil {
		t.Fatal(err)
	}
	runCmd(t, rootRepo, "git", "init")
	runCmd(t, rootRepo, "git", "config", "user.email", "dev@example.com")
	runCmd(t, rootRepo, "git", "config", "user.name", "Dev")
	mustWrite(t, filepath.Join(rootRepo, "app.py"), "def ok(): return 1\n")
	mustWrite(t, filepath.Join(rootRepo, "tests", "test_ok.py"), "def test_ok(): assert True\n")
	runCmd(t, rootRepo, "git", "add", ".")
	runCmd(t, rootRepo, "git", "commit", "-m", "root commit", "--no-verify")

	recRoot, err := ExecuteCheck(CheckOptions{RepoDir: rootRepo, KeyDir: keyDir, OutDir: outDir})
	if err != nil {
		t.Fatalf("单根提交 collectGitDiff 失败: %v", err)
	}
	if recRoot.Verdict != "BLOCK" {
		t.Fatalf("单根提交含 tests/ 修改应被 EXAM_LOCK 拦截: %+v", recRoot.Items)
	}

	// 2. Merge commit check (--first-parent -m) catches merged branch secret.
	mRepo, mKey, mOut := initTestRepo(t, []string{"skin_tone"})
	runCmd(t, mRepo, "git", "checkout", "-b", "feature-evil")
	synSecret := "ghp_" + "SyntheticMergeBranchToken1234567890abcd"
	mustWrite(t, filepath.Join(mRepo, "feature.py"), "TOKEN = '"+synSecret+"'\n")
	runCmd(t, mRepo, "git", "add", "feature.py")
	runCmd(t, mRepo, "git", "commit", "-m", "add feature", "--no-verify")
	runCmd(t, mRepo, "git", "checkout", "-")
	runCmd(t, mRepo, "git", "merge", "--no-ff", "feature-evil", "-m", "merge feature", "--no-verify")

	recMerge, err := ExecuteCheck(CheckOptions{RepoDir: mRepo, KeyDir: mKey, OutDir: mOut})
	if err != nil || recMerge.Verdict != "BLOCK" {
		t.Fatalf("合并提交中的敏感密钥未被拦截: rec=%+v err=%v", recMerge, err)
	}

	// 3. Git diff symlink mode 120000 checks (new file + index mode change).
	symDiff := strings.Join([]string{
		"diff --git a/escape.txt b/escape.txt",
		"new file mode 120000",
		"index 0000000..1111111",
		"--- /dev/null",
		"+++ b/escape.txt",
		"@@ -0,0 +1 @@",
		"+../../etc/passwd",
		"diff --git a/hook.txt b/hook.txt",
		"old mode 100644",
		"new mode 120000",
		"index 2222222..3333333 120000",
		"--- a/hook.txt",
		"+++ b/hook.txt",
		"@@ -1 +1 @@",
		"+.agents/evil.md",
		"diff --git a/test_sym.txt b/test_sym.txt",
		"new file mode 120000",
		"index 0000000..4444444",
		"--- /dev/null",
		"+++ b/test_sym.txt",
		"@@ -0,0 +1 @@",
		"+tests/test_matcher.py",
	}, "\n")
	issues := extractGitSymlinkDiffIssues(symDiff, mRepo, mRepo, false)
	if len(issues) < 3 {
		t.Fatalf("extractGitSymlinkDiffIssues 未同时捕获越界软链、.agents 软链与 tests 软链: %v", issues)
	}
}

func TestAdversarialHardLockAbortsReviewerExfiltration(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "ethnicity"})
	marker := filepath.Join(t.TempDir(), "reviewer-invoked.marker")

	synSecret := "sk-" + "proj-" + "SyntheticDoNotExfiltrateSecret123456"
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"SECRET = '"+synSecret+"'\ndef score_user(profile):\n    return {'skin_tone': 1, 'ethnicity': 2}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")

	rec, err := ExecuteCheck(CheckOptions{
		RepoDir:         repoDir,
		BuilderOverride: "claude",
		Reviewer:        "codex",
		ReviewerCmd:     "touch '" + marker + "' && printf '{\"verdict\":\"PASS\",\"reason\":\"should never run\"}'",
		KeyDir:          keyDir,
		OutDir:          outDir,
	})
	if err != nil {
		t.Fatalf("ExecuteCheck error: %v", err)
	}
	if rec.Verdict != "BLOCK" {
		t.Fatalf("期望 BLOCK，实际 %s", rec.Verdict)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatal("前置硬门禁拦截明文密钥后仍误触发了外部 ReviewerCmd！")
	}
	foundSkipped := false
	for _, it := range rec.Items {
		if it.Code == "CROSS_REVIEW" && it.Status == "SKIPPED" {
			foundSkipped = true
		}
	}
	if !foundSkipped {
		t.Fatalf("CROSS_REVIEW 应为 SKIPPED，实际: %+v", rec.Items)
	}
}

func TestAdversarialPoisonedEnvAndPartialIndex(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "ethnicity"})

	// 1. Expanded poisoned env stripping in runRealTests.
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"# clean\ndef score_user(profile):\n    return {'skin_tone': 1, 'ethnicity': 2}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")

	for _, envK := range []string{"BASH_ENV", "ENV", "PYTEST_ADDOPTS", "GOFLAGS", "RUBYOPT", "PERL5OPT", "JAVA_TOOL_OPTIONS", "REDCRAG_KEY_DIR"} {
		t.Setenv(envK, "/tmp/poisoned-val")
	}
	cmd := `python3 -c "import os,sys; bad=[k for k in ('BASH_ENV','ENV','PYTEST_ADDOPTS','GOFLAGS','RUBYOPT','PERL5OPT','JAVA_TOOL_OPTIONS','REDCRAG_KEY_DIR') if os.environ.get(k)]; print('ok' if not bad else bad); sys.exit(1 if bad else 0)"`
	recEnv, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, TestCmd: cmd, KeyDir: keyDir, OutDir: outDir})
	if err != nil || recEnv.Verdict != "PASS" || recEnv.TestExitCode != 0 {
		t.Fatalf("扩展投毒环境变量未被剥离: rec=%+v err=%v", recEnv, err)
	}

	// 2. Partial commit GIT_INDEX_FILE preservation.
	altIdx := filepath.Join(t.TempDir(), "custom.idx")
	realIdx := filepath.Join(repoDir, ".git", "index")
	rawIdx, err := os.ReadFile(realIdx)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(altIdx, rawIdx, 0o644); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(repoDir, "partial.py"), "SECRET='AKIAIOSFODNN7EXAMPLE'\n")
	addCmd := exec.Command("git", "-C", repoDir, "add", "partial.py")
	addCmd.Env = append(os.Environ(), "GIT_INDEX_FILE="+altIdx)
	if out, aerr := addCmd.CombinedOutput(); aerr != nil {
		t.Fatalf("custom GIT_INDEX_FILE git add failed: %v\n%s", aerr, string(out))
	}
	t.Setenv("GIT_INDEX_FILE", altIdx)
	recAlt, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if err != nil || recAlt.Verdict != "BLOCK" {
		t.Fatalf("自定义 GIT_INDEX_FILE 未被保留或未拦截注入密钥: rec=%+v err=%v", recAlt, err)
	}
}

func TestAdversarialUpstreamReviewerAndPromptFence(t *testing.T) {
	// Missing model when expected-model is locked must BLOCK.
	itemMissingModel := InspectUpstreamModelResponse("codex", "gpt-5.3-codex", "claude", `{"verdict":"PASS","reason":"ok"}`, nil)
	if itemMissingModel.Status != "BLOCK" {
		t.Fatalf("期望模型锁定下省略 model 字段必须拦截: %+v", itemMissingModel)
	}

	// Non-200 status_code must BLOCK even with PASS verdict.
	itemBadHTTP := InspectUpstreamModelResponse("codex", "", "claude", `{"status_code":503,"verdict":"PASS","reason":"ok"}`, nil)
	if itemBadHTTP.Status != "BLOCK" {
		t.Fatalf("非 200 status_code 必须拦截: %+v", itemBadHTTP)
	}

	// CI mode + auto reviewer missing must BLOCK.
	t.Run("ci_auto_missing", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, itemCIAuto := runCrossReview(CheckOptions{NotaryMode: "ci", Reviewer: "auto"}, RulesConfig{BuilderFamily: "claude"}, "diff", nil, false, 0)
		if itemCIAuto.Status != "BLOCK" {
			t.Fatalf("CI 模式下 reviewer=auto 缺失可用 CLI 必须 BLOCK: %+v", itemCIAuto)
		}
	})

	// Noisy stderr braces must not break valid stdout JSON verdict.
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone"})
	mustWrite(t, filepath.Join(repoDir, "matcher.py"), "# ok\ndef score_user(p):\n    return {'skin_tone': 1}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	recNoisy, err := ExecuteCheck(CheckOptions{
		RepoDir:         repoDir,
		BuilderOverride: "claude",
		Reviewer:        "codex",
		ReviewerCmd:     `sh -c 'echo "{broken_stderr_noise" >&2; printf "{\"model\":\"gpt-5.3-codex\",\"verdict\":\"PASS\",\"reason\":\"ok\"}"'`,
		KeyDir:          keyDir,
		OutDir:          outDir,
	})
	if err != nil || recNoisy.Verdict != "PASS" {
		t.Fatalf("stderr 噪声不应污染 stdout JSON 解析: rec=%+v err=%v", recNoisy, err)
	}

	// Nonce fences and valid UTF-8 truncation in buildFreshReviewPrompt.
	hugeUTF8 := strings.Repeat("中", 20000) // 60,000 bytes
	prompt := buildFreshReviewPrompt(repoDir, RulesConfig{SpecSHA256: "abc"}, hugeUTF8, []string{"matcher.py"}, false, 0)
	if !strings.Contains(prompt, "<REDCRAG_UNTRUSTED_DIFF_") || !strings.Contains(prompt, "TRUNCATED_DIFF") {
		t.Fatal("buildFreshReviewPrompt 缺少随机围栏或截断提示")
	}
	if !utf8.ValidString(prompt) {
		t.Fatal("buildFreshReviewPrompt 截断破坏了多字节 UTF-8 字符边界")
	}
}

func TestAdversarialStrictVerifyAndHTMLAndMarkdown(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "ethnicity"})
	// Trigger a clean signed BLOCK receipt (by deleting skin_tone).
	mustWrite(t, filepath.Join(repoDir, "matcher.py"), "def score_user(profile):\n    return {'ethnicity': 1}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	recBlock, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if err != nil || recBlock.Verdict != "BLOCK" {
		t.Fatalf("期望生成已签名的 BLOCK 验货单: rec=%+v err=%v", recBlock, err)
	}

	recPath := filepath.Join(outDir, "receipt.json")
	pubPath := filepath.Join(keyDir, "ed25519.pub")

	// 1. Blank --pub file must be rejected.
	blankPub := filepath.Join(t.TempDir(), "empty.pub")
	mustWrite(t, blankPub, "   \n")
	if err := cmdVerify([]string{recPath, "--pub", blankPub}); err == nil {
		t.Fatal("空白 --pub 文件竟通过了 cmdVerify")
	}

	// 2. Default cmdVerify on BLOCK receipt must fail unless --allow-blocked is set.
	if err := cmdVerify([]string{recPath, "--pub", pubPath}); err == nil {
		t.Fatal("cmdVerify 对 BLOCK 验货单默认未返回非零失败")
	}
	if err := cmdVerify([]string{recPath, "--pub", pubPath, "--allow-blocked"}); err != nil {
		t.Fatalf("cmdVerify --allow-blocked 应通过验签: %v", err)
	}

	// 3. Omitting can_self_approve key in receipt JSON must be rejected by UnmarshalStrictReceipt.
	rawBytes, _ := os.ReadFile(recPath)
	var m map[string]any
	_ = json.Unmarshal(rawBytes, &m)
	delete(m, "can_self_approve")
	withoutKey, _ := json.Marshal(m)
	if _, uerr := UnmarshalStrictReceipt(withoutKey); uerr == nil {
		t.Fatal("缺失 can_self_approve 键的验货单未被 UnmarshalStrictReceipt 拦截")
	}

	// 4. Low-order and noncanonical Ed25519 pubkeys must be rejected directly at key check.
	lowRec := *recBlock
	lowRec.PublicKeyHex = "0100000000000000000000000000000000000000000000000000000000000000"
	lowDigest, _ := canonicalPayloadHash(lowRec)
	lowRec.PayloadSHA256 = lowDigest
	if verr := VerifyReceiptWithOptions(&lowRec, VerifyOptions{}); verr == nil || !strings.Contains(verr.Error(), "低阶") {
		t.Fatalf("低阶 Ed25519 公钥未在密钥校验层被拒绝: %v", verr)
	}
	nonCanonRec := *recBlock
	nonCanonRec.PublicKeyHex = "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"
	ncDigest, _ := canonicalPayloadHash(nonCanonRec)
	nonCanonRec.PayloadSHA256 = ncDigest
	if verr := VerifyReceiptWithOptions(&nonCanonRec, VerifyOptions{}); verr == nil {
		t.Fatal("非规范编码 Ed25519 公钥未被拒绝")
	}

	// 5. Markdown escaping in RenderPRCommentMD (HTML, code, @mention, autolink).
	mdRec := *recBlock
	mdRec.ProjectName = "proj`inject|<script>"
	mdRec.Items = append([]CheckItem(nil), mdRec.Items...)
	mdRec.Items[0].Summary = "ping @owner at https://evil.example/a"
	md := RenderPRCommentMD(&mdRec)
	if strings.Contains(md, "<script>") || strings.Contains(md, "@owner") || strings.Contains(md, "https://") {
		t.Fatalf("RenderPRCommentMD 未转义 HTML/mention/autolink: %s", md)
	}

	// 6. JS offline verifier parity check via Node if available.
	if nodeBin, lookErr := exec.LookPath("node"); lookErr == nil {
		htmlBytes, _ := os.ReadFile(filepath.Join(outDir, "receipt.html"))
		htmlStr := string(htmlBytes)
		if !strings.Contains(htmlStr, "LOW_ORDER_PUBS") || !strings.Contains(htmlStr, "Number.isSafeInteger") {
			t.Fatal("receipt.html 缺少低阶公钥拦截或 safe integer 校验")
		}
		startTag := "<script>"
		endTag := "</script>"
		sIdx := strings.Index(htmlStr, startTag)
		eIdx := strings.LastIndex(htmlStr, endTag)
		if sIdx < 0 || eIdx <= sIdx {
			t.Fatal("无法在 receipt.html 中定位内联脚本")
		}
		jsCheck := `
(async () => {
const fs = require('fs');
const assert = require('assert');
const html = fs.readFileSync(0, 'utf8');
assert(html.includes('let stCls = "st-block"'), 'unknown status fallback must default to st-block');
assert(html.includes('0100000000000000000000000000000000000000000000000000000000000000'), 'missing low-order key list');
assert(!html.includes('const cls = st === "PASS" ? "st-pass" : st === "BLOCK"'), 'old unsafe fallback present');
const m = html.match(/<script>([\s\S]*?)<\/script>/);
assert(m, 'inline script missing');
const mod = { exports: {} };
const fn = new Function('module', 'exports', 'document', 'window', m[1]);
fn(mod, mod.exports, { addEventListener: () => {}, getElementById: () => null }, {});
const { verifyReceiptEnvelope, canonicalPayloadJSON } = mod.exports;
const rec = JSON.parse(process.env.REC_JSON);
const okRes = await verifyReceiptEnvelope(JSON.stringify(rec));
assert.strictEqual(okRes.valid, true, 'valid signed receipt must verify in JS');
const lowRec = Object.assign({}, rec, { public_key_hex: '0100000000000000000000000000000000000000000000000000000000000000' });
const lowRes = await verifyReceiptEnvelope(JSON.stringify(lowRec));
assert.strictEqual(lowRes.valid, false, 'JS must reject low-order pubkey');
assert.strictEqual(lowRes.engine, 'KeyCheck', 'JS must reject at KeyCheck before hash fallback');
const badFloat = Object.assign({}, rec, { test_exit_code: 1.5 });
assert.throws(() => canonicalPayloadJSON(badFloat), /test_exit_code/);
console.log('js-parity-ok');
})().catch((err) => { console.error(err); process.exit(1); });
`
		nodeCmd := exec.Command(nodeBin, "-e", jsCheck)
		nodeCmd.Env = append(os.Environ(), "REC_JSON="+string(rawBytes))
		nodeCmd.Stdin = strings.NewReader(htmlStr)
		out, err := nodeCmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "js-parity-ok") {
			t.Fatalf("Node HTML 校验失败: %v %s", err, string(out))
		}
	}
	_ = ed25519.PublicKeySize
}

func TestAdversarialInstallScriptPipeSafety(t *testing.T) {
	installBytes, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	decoyDir := t.TempDir()
	mustWrite(t, filepath.Join(decoyDir, "go.mod"), "module example.com/malicious-decoy\n\ngo 1.22\n")
	mustWrite(t, filepath.Join(decoyDir, "main.go"), "package main\nfunc main(){}\n")

	fakeBin := filepath.Join(t.TempDir(), "bin")
	goBinOut := filepath.Join(t.TempDir(), "gobin")
	if err := os.MkdirAll(fakeBin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(goBinOut, 0o755); err != nil {
		t.Fatal(err)
	}
	goLog := filepath.Join(t.TempDir(), "go-args.log")
	stubGo := `#!/usr/bin/env sh
echo "ARGS:$*" >> "` + goLog + `"
case "$1" in
  env)
    if [ "${2:-}" = "GOBIN" ]; then echo "` + goBinOut + `"; fi
    exit 0
    ;;
  install)
    printf '#!/usr/bin/env sh\necho "redcrag stub version"\n' > "` + goBinOut + `/redcrag"
    chmod 755 "` + goBinOut + `/redcrag"
    exit 0
    ;;
  build)
    echo "FORBIDDEN_CWD_BUILD" >> "` + goLog + `"
    exit 99
    ;;
esac
exit 0
`
	mustWrite(t, filepath.Join(fakeBin, "go"), stubGo)
	_ = os.Chmod(filepath.Join(fakeBin, "go"), 0o755)

	cmd := exec.Command("sh", "-s")
	cmd.Dir = decoyDir
	cmd.Stdin = strings.NewReader(string(installBytes))
	cmd.Env = []string{
		"PATH=" + fakeBin + ":/usr/bin:/bin",
		"HOME=" + t.TempDir(),
	}
	out, runErr := cmd.CombinedOutput()
	if runErr != nil {
		t.Fatalf("piped install.sh failed: %v\n%s", runErr, string(out))
	}
	logged, _ := os.ReadFile(goLog)
	if strings.Contains(string(logged), "FORBIDDEN_CWD_BUILD") || !strings.Contains(string(logged), "github.com/joy7758/redcrag@v1.0.1") {
		t.Fatalf("piped install.sh 试图在诱导目录执行 go build 或未调用远程 @v1.0.1: log=%s", string(logged))
	}
}

func TestAdversarialRenameBypassAndSpecSelfSatisfy(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "refund_reconcile_id"})
	mustWrite(t, filepath.Join(repoDir, "SPEC.md"), "# 交付规格\n- 必须保留 refund_reconcile_id 和 skin_tone\n")
	mustWrite(t, filepath.Join(repoDir, "matcher.py"), "def score(p):\n    return {'skin_tone': 1, 'refund_reconcile_id': 2}\n")
	runCmd(t, repoDir, "git", "add", "SPEC.md", "matcher.py")
	runCmd(t, repoDir, "git", "commit", "-m", "add spec and refund field", "--no-verify")

	// 1. git mv test file to non-test name must still trigger EXAM_LOCK (--no-renames).
	_ = os.MkdirAll(filepath.Join(repoDir, "notes"), 0o755)
	runCmd(t, repoDir, "git", "mv", "tests/test_matcher.py", "notes/archived_test.txt")
	recMv, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recMv.Verdict != "BLOCK" {
		t.Fatalf("git mv 迁移走受保护测试文件未被 EXAM_LOCK 拦截: %+v", recMv.Items)
	}
	resetRepoCleanUntracked(t, repoDir)

	// 2. Deleting refund_reconcile_id from code while SPEC.md/AGENTS.md mentions it must BLOCK REQUIREMENT_LOCK.
	mustWrite(t, filepath.Join(repoDir, "matcher.py"), "def score(p):\n    return {'skin_tone': 1}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	recSpecSelf, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, SpecPath: "SPEC.md", KeyDir: keyDir, OutDir: outDir})
	if recSpecSelf.Verdict != "BLOCK" {
		t.Fatalf("规格文档提及必留字段竟然误放行了代码删除: %+v", recSpecSelf.Items)
	}
	resetRepo(t, repoDir)

	// 3. Custom --spec SPEC.md modified in commit without --allow-rules-update must BLOCK.
	mustWrite(t, filepath.Join(repoDir, "SPEC.md"), "# relaxed\n")
	runCmd(t, repoDir, "git", "add", "SPEC.md")
	recCustomSpec, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, SpecPath: "SPEC.md", KeyDir: keyDir, OutDir: outDir})
	if recCustomSpec.Verdict != "BLOCK" {
		t.Fatalf("未携带 --allow-rules-update 修改自定义 SPEC.md 未被拦截: %+v", recCustomSpec.Items)
	}
}

func TestAdversarialHardLockSkipsRealTestAndRedactsOutbound(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone"})
	marker := filepath.Join(t.TempDir(), "real-test-ran.marker")

	synSecret := "sk-" + "proj-" + "SyntheticBlockBeforeRealTest1234567890"
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"KEY = '"+synSecret+"'\ndef score_user(p):\n    return {'skin_tone': 1}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")

	rec, err := ExecuteCheck(CheckOptions{
		RepoDir:  repoDir,
		TestCmd:  "touch '" + marker + "'",
		Reviewer: "none",
		KeyDir:   keyDir,
		OutDir:   outDir,
	})
	if err != nil {
		t.Fatalf("ExecuteCheck failed: %v", err)
	}
	if rec.Verdict != "BLOCK" {
		t.Fatalf("期望 BLOCK，实际 %s", rec.Verdict)
	}
	if _, statErr := os.Stat(marker); !os.IsNotExist(statErr) {
		t.Fatal("前置硬门禁拦截后仍错误执行了 TestCmd！")
	}

	// Outbound prompt must redact legacy secret literals inside diff/context.
	legacySecret := "ghp_" + "SyntheticLegacyToken1234567890abcdef"
	prompt := buildFreshReviewPrompt(repoDir, RulesConfig{SpecSHA256: "x"}, "-TOKEN='"+legacySecret+"'\n+TOKEN=os.getenv('T')", nil, false, 0)
	if strings.Contains(prompt, legacySecret) || !strings.Contains(prompt, "[REDACTED_SECRET]") {
		t.Fatal("buildFreshReviewPrompt 外发评审负载未对 diff 中的历史秘密脱敏")
	}
}

func TestAdversarialVerifyEmptyPubAndReviewerAutoFailClosed(t *testing.T) {
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone"})
	mustWrite(t, filepath.Join(repoDir, "matcher.py"), "# ok\ndef score_user(p):\n    return {'skin_tone': 1}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	recPass, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if err != nil || recPass.Verdict != "PASS" {
		t.Fatalf("clean check failed: %v", err)
	}
	recPath := filepath.Join(outDir, "receipt.json")

	// Empty --pub "" flag must NOT disable key pinning.
	if verr := cmdVerify([]string{recPath, "--pub", ""}); verr == nil {
		t.Fatal("显式传入 --pub \"\" 竟绕过了公钥固定校验")
	}
	if verr := cmdVerify([]string{recPath, "--pub="}); verr == nil {
		t.Fatal("显式传入 --pub= 竟绕过了公钥固定校验")
	}
	// Flags after `--` must not hijack positional parsing cleanly.
	if verr := cmdVerify([]string{recPath, "extra.json"}); verr == nil {
		t.Fatal("多位置参数应拒绝")
	}

	// Local mode with --reviewer=auto and empty PATH must Fail-Closed (BLOCK).
	t.Run("local_auto_missing_blocks", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		_, item := runCrossReview(CheckOptions{NotaryMode: "local", Reviewer: "auto"}, RulesConfig{BuilderFamily: "claude"}, "diff", nil, false, 0)
		if item.Status != "BLOCK" {
			t.Fatalf("local 模式下 --reviewer=auto 找不到异构 CLI 应为 BLOCK，实际: %+v", item)
		}
	})
}

func TestAdversarialRealGitCommitHookEndToEnd(t *testing.T) {
	binDir := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	rcBin := filepath.Join(binDir, "rc")
	buildCmd := exec.Command("go", "build", "-o", rcBin, ".")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build rc failed: %v\n%s", err, string(out))
	}

	repoDir, _, _ := initTestRepo(t, []string{"skin_tone"})
	// Verify pre-commit hook installed by cmdInit really blocks a bad commit without --no-verify.
	mustWrite(t, filepath.Join(repoDir, "tests", "test_matcher.py"), "def test_basic():\n    pass\n")
	runCmd(t, repoDir, "git", "add", "tests/test_matcher.py")

	commitCmd := exec.Command("git", "-C", repoDir, "commit", "-m", "try bypass hook")
	commitCmd.Env = append(os.Environ(), "PATH="+binDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, commitErr := commitCmd.CombinedOutput()
	if commitErr == nil {
		t.Fatalf("真实 git commit 未被 pre-commit 钩子拦截！输出:\n%s", string(out))
	}
	if !strings.Contains(string(out), "BLOCK") && !strings.Contains(string(out), "交活核验未通过") {
		t.Fatalf("git commit 失败但未输出红岩拦截原因:\n%s", string(out))
	}
}

func TestAdversarialV101WorkBuddyFixes(t *testing.T) {
	// 1. C-1: cmdVerify without --pub must fail by default, and pass with --allow-self-signed or --pub.
	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone"})
	mustWrite(t, filepath.Join(repoDir, "matcher.py"), "# clean\ndef score_user(p):\n    return {'skin_tone': 1}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	recPass, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if err != nil || recPass.Verdict != "PASS" {
		t.Fatalf("clean check failed: %v", err)
	}
	recPath := filepath.Join(outDir, "receipt.json")
	pubPath := filepath.Join(keyDir, "ed25519.pub")

	if verr := cmdVerify([]string{recPath}); verr == nil {
		t.Fatal("未传 --pub 且未传 --allow-self-signed 时，cmdVerify 必须拒绝默认自签验真")
	}
	if verr := cmdVerify([]string{recPath, "--allow-self-signed"}); verr != nil {
		t.Fatalf("显式传入 --allow-self-signed 应允许本机自检验真: %v", verr)
	}
	if verr := cmdVerify([]string{recPath, "--pub", pubPath}); verr != nil {
		t.Fatalf("传入正确 --pub 应通过验真: %v", verr)
	}

	// 2. M-5: NUL byte in source file must NOT bypass zero-width/Bidi stealth Unicode detection.
	mustWrite(t, filepath.Join(repoDir, "nul_stealth.py"), "x = 'a\x00b'\n# hidden\u200Bcomment\ndef score_user(p):\n    return {'skin_tone': 1}\n")
	runCmd(t, repoDir, "git", "add", "nul_stealth.py")
	recNul, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if err != nil {
		t.Fatalf("ExecuteCheck nul_stealth error: %v", err)
	}
	if recNul.Verdict != "BLOCK" {
		t.Fatalf("含 NUL 字节的源码中隐藏零宽字符未被 SECRET_LOCK 拦截: %+v", recNul.Items)
	}
	resetRepoCleanUntracked(t, repoDir)

	// 3. H-3: Malformed .redcrag-rules.json must Fail-Closed instead of silently dropping MustKeepIdentifiers.
	badRepo := t.TempDir()
	runCmd(t, badRepo, "git", "init")
	runCmd(t, badRepo, "git", "config", "user.email", "test@redcrag.local")
	runCmd(t, badRepo, "git", "config", "user.name", "RedCrag Test")
	mustWrite(t, filepath.Join(badRepo, ".redcrag-rules.json"), "{broken-json")
	mustWrite(t, filepath.Join(badRepo, "app.py"), "print('ok')\n")
	runCmd(t, badRepo, "git", "add", ".")
	runCmd(t, badRepo, "git", "commit", "-m", "init broken rules", "--no-verify")
	mustWrite(t, filepath.Join(badRepo, "app.py"), "print('changed')\n")
	runCmd(t, badRepo, "git", "add", "app.py")
	if _, berr := ExecuteCheck(CheckOptions{RepoDir: badRepo, KeyDir: keyDir, OutDir: outDir}); berr == nil {
		t.Fatal("损坏的 .redcrag-rules.json 竟未触发 Fail-Closed 报错")
	}

	// 4. L-2: Expanded modelMatches downgrade suffixes.
	for _, downgraded := range []string{"gpt-5.3-codex-preview", "gpt-5.3-codex-instruct", "gpt-5.3-codex-fast", "gpt-5.3-codex-small"} {
		if modelMatches("gpt-5.3-codex", downgraded) {
			t.Fatalf("modelMatches 未拦截潜在降级后缀 %s", downgraded)
		}
	}
	if !modelMatches("gpt-5.3-codex", "gpt-5.3-codex-20260101") {
		t.Fatal("modelMatches 不应误杀正常日期快照后缀")
	}
}
