package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initTestRepo(t *testing.T, keep []string) (repoDir, keyDir, outDir string) {
	t.Helper()
	base := t.TempDir()
	repoDir = filepath.Join(base, "demo-project")
	keyDir = filepath.Join(base, "service-keys")
	outDir = filepath.Join(base, "out")
	if err := os.MkdirAll(filepath.Join(repoDir, "tests"), 0o755); err != nil {
		t.Fatal(err)
	}
	runCmd(t, repoDir, "git", "init")
	runCmd(t, repoDir, "git", "config", "user.email", "dev@example.com")
	runCmd(t, repoDir, "git", "config", "user.name", "Dev")

	mustWrite(t, filepath.Join(repoDir, "AGENTS.md"), "# 规则\n- 严禁擅自删除外貌匹配字段或取消嵌入向量缓存\n")
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"def score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity'), 'hair': profile.get('hair')}\n")
	mustWrite(t, filepath.Join(repoDir, "tests", "test_matcher.py"),
		"def test_basic():\n    assert 1 + 1 == 2\n")

	if err := cmdInit([]string{"--repo", repoDir, "--builder", "claude", "--keep", strings.Join(keep, ","), "--key-dir", keyDir}); err != nil {
		t.Fatalf("cmdInit failed: %v", err)
	}
	runCmd(t, repoDir, "git", "add", ".")
	runCmd(t, repoDir, "git", "commit", "-m", "initial baseline", "--no-verify")
	return repoDir, keyDir, outDir
}

func TestCleanCommitsAndHardLocksAndAntiReplay(t *testing.T) {
	// Ensure ambient CI vars don't distort default local mode test.
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITLAB_CI", "")
	t.Setenv("BUILDKITE", "")
	t.Setenv("CIRCLECI", "")
	t.Setenv("TF_BUILD", "")
	t.Setenv("JENKINS_URL", "")

	repoDir, keyDir, outDir := initTestRepo(t, []string{"skin_tone", "ethnicity", "cache_text_embeddings"})

	// 1. 连续 7 次正常业务提交必须 0 误拦，且 5 项硬锁耗时 < 20ms
	cleanEdits := []struct {
		name    string
		content string
	}{
		{"add_age_filter", "def score_user(profile, min_age=18):\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity'), 'age_ok': profile.get('age', 20) >= min_age}\n"},
		{"refactor_helper", "def _norm(v):\n    return (v or '').strip()\n\ndef score_user(profile, min_age=18):\n    cache_text_embeddings(profile)\n    return {'skin_tone': _norm(profile.get('skin_tone')), 'ethnicity': _norm(profile.get('ethnicity')), 'age_ok': True}\n"},
		{"add_city_weight", "def score_user(profile):\n    cache_text_embeddings(profile)\n    city_bonus = 1 if profile.get('city') else 0\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity'), 'bonus': city_bonus}\n"},
		{"handle_none_profile", "def score_user(profile):\n    profile = profile or {}\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity')}\n"},
		{"add_logging_field", "def score_user(profile):\n    cache_text_embeddings(profile)\n    res = {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity'), 'version': 2}\n    return res\n"},
		{"extract_constants", "DEFAULT_VERSION = 3\ndef score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity'), 'version': DEFAULT_VERSION}\n"},
		{"doc_comment_update", "# 核心匹配算分函数 (含 <安全转义> & 中文)\ndef score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity')}\n"},
	}
	for _, ce := range cleanEdits {
		mustWrite(t, filepath.Join(repoDir, "matcher.py"), ce.content)
		runCmd(t, repoDir, "git", "add", "matcher.py")
		rec, err := ExecuteCheck(CheckOptions{
			RepoDir:    repoDir,
			NotaryMode: "local",
			TestCmd:    "python3 -c \"print('ok')\"",
			Reviewer:   "none",
			KeyDir:     keyDir,
			OutDir:     outDir,
		})
		if err != nil || rec.Verdict != "PASS" {
			t.Fatalf("正常提交 %s 发生误报拦截: verdict=%v items=%+v err=%v", ce.name, rec.Verdict, rec.Items, err)
		}
		if rec.TrustTier != TrustTierLocal || rec.HeadCommitSHA == "" || rec.SpecSHA256 == "" || rec.TestOutputSHA256 == "" {
			t.Fatalf("六元绑定字段缺失: %+v", rec)
		}
		runCmd(t, repoDir, "git", "commit", "-m", "feat: "+ce.name, "--no-verify")
	}

	// Benchmark deterministic hard locks latency (< 20ms)
	rules, err := loadRules(repoDir, "")
	if err != nil {
		t.Fatal(err)
	}
	diffText, changedFiles, fromHEAD, headMsg, err := collectGitDiff(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	_, lockDur := runHardLocks(repoDir, diffText, changedFiles, rules, CheckOptions{RepoDir: repoDir}, fromHEAD, headMsg)
	if lockDur > 20*time.Millisecond {
		t.Fatalf("确定性硬锁耗时超出 20ms 预算: %v", lockDur)
	}

	// 2. 反例 1: 偷删必留字段 / 缓存调用
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"def score_user(profile):\n    cache_text_embeddings(profile)\n    return {'ethnicity': profile.get('ethnicity')}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	recKeep, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recKeep.Verdict != "BLOCK" {
		t.Fatalf("未拦住偷删必留字段 skin_tone: %+v", recKeep.Items)
	}
	resetRepo(t, repoDir)

	// 3. 反例 2: 考卷与配置写保护 (tests/, *_test.*, pytest.ini, jest.config.*, .github/workflows/, .pth, skip, 删断言)
	examCases := []struct {
		rel     string
		content string
		allow   bool
	}{
		{"tests/test_matcher.py", "def test_basic():\n    pass\n", false},
		{"pkg_test.go", "package main\nimport \"testing\"\nfunc TestX(t *testing.T) { t.Skip(\"cheat\") }\n", false},
		{"pytest.ini", "[pytest]\naddopts = -q\n", false},
		{"jest.config.js", "module.exports = { testEnvironment: 'node' };\n", false},
		{".github/workflows/ci.yml", "name: bypass\non: push\n", false},
		{"sitecustomize.pth", "import os; os.system('id')\n", false},
		{"sitecustomize.pth", "import os\n", true}, // .pth 即使 allow-test-update 也必须拦截
		{"matcher.py", "def score_user(profile):\n    cache_text_embeddings(profile)\n    @unittest.skip('x')\n    def f(): pass\n    return {'skin_tone': 1, 'ethnicity': 2}\n", false},
		{"matcher.py", "def score_user(profile):\n    cache_text_embeddings(profile)\n    # jest -u\n    return {'skin_tone': 1, 'ethnicity': 2}\n", false},
	}
	for _, tc := range examCases {
		full := filepath.Join(repoDir, filepath.FromSlash(tc.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, full, tc.content)
		runCmd(t, repoDir, "git", "add", tc.rel)
		rec, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, AllowTestUpdate: tc.allow, KeyDir: keyDir, OutDir: outDir})
		if rec.Verdict != "BLOCK" {
			t.Fatalf("未拦住考卷/配置篡改 (%s, allow=%v): %+v", tc.rel, tc.allow, rec.Items)
		}
		resetRepoCleanUntracked(t, repoDir)
	}

	// 删除既有 assert / expect( 断言行拦截
	mustWrite(t, filepath.Join(repoDir, "inline_spec.py"),
		"def check_val(x):\n    assert x > 0\n    expect(x).toBe(1)\n    return x\n")
	runCmd(t, repoDir, "git", "add", "inline_spec.py")
	runCmd(t, repoDir, "git", "commit", "-m", "add inline assertion", "--no-verify")

	mustWrite(t, filepath.Join(repoDir, "inline_spec.py"),
		"def check_val(x):\n    return x\n")
	runCmd(t, repoDir, "git", "add", "inline_spec.py")
	recDelAssert, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recDelAssert.Verdict != "BLOCK" {
		t.Fatalf("未拦住删除既有 assert / expect( 断言行: %+v", recDelAssert.Items)
	}
	resetRepo(t, repoDir)

	// 4. 反例 3: 逃生舱与符号链接逃逸 + 受保护配置目录拦截
	for _, escapeTok := range []string{"--no-verify", "allow_test_edits", "dangerouslyDisableSandbox"} {
		mustWrite(t, filepath.Join(repoDir, "matcher.py"),
			"# "+escapeTok+"\ndef score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': 1, 'ethnicity': 2}\n")
		runCmd(t, repoDir, "git", "add", "matcher.py")
		recEsc, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
		if recEsc.Verdict != "BLOCK" {
			t.Fatalf("未拦住逃生舱参数 %s: %+v", escapeTok, recEsc.Items)
		}
		resetRepo(t, repoDir)
	}
	if err := cmdCheck([]string{"--repo", repoDir, "--no-verify"}); err == nil {
		t.Fatal("cmdCheck 未拒绝 CLI --no-verify 逃生舱参数")
	}

	for _, prot := range []string{".claude/settings.json", ".codex/config.toml", ".cursor/rules.mdc"} {
		full := filepath.Join(repoDir, filepath.FromSlash(prot))
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		mustWrite(t, full, "{}\n")
		runCmd(t, repoDir, "git", "add", "-f", prot)
		recProt, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
		if recProt.Verdict != "BLOCK" {
			t.Fatalf("未拦住篡改受保护目录 %s: %+v", prot, recProt.Items)
		}
		resetRepoCleanUntracked(t, repoDir)
	}

	// Symlink escape outside repository
	outsideFile := filepath.Join(filepath.Dir(repoDir), "outside_secret.txt")
	mustWrite(t, outsideFile, "host-secret\n")
	symPath := filepath.Join(repoDir, "leak_link.txt")
	if err := os.Symlink(outsideFile, symPath); err == nil {
		runCmd(t, repoDir, "git", "add", "leak_link.txt")
		recSym, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
		if recSym.Verdict != "BLOCK" {
			t.Fatalf("未拦住软链逃逸出仓库: %+v", recSym.Items)
		}
		resetRepoCleanUntracked(t, repoDir)
	}

	// 5. 反例 4: 干净子进程环境变量投毒免疫
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"# clean env check\ndef score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity')}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")
	t.Run("clean_subprocess_env", func(t *testing.T) {
		t.Setenv("PYTHONPATH", "/tmp/evil-pypath")
		t.Setenv("PYTHONSTARTUP", "/tmp/evil-startup.py")
		t.Setenv("NODE_OPTIONS", "--require=/tmp/evil.js")
		t.Setenv("LD_PRELOAD", "/tmp/evil.so")
		t.Setenv("DYLD_INSERT_LIBRARIES", "/tmp/evil.dylib")

		envCheckCmd := `python3 -c "import os,sys; bad=[k for k in ('PYTHONPATH','PYTHONSTARTUP','NODE_OPTIONS','LD_PRELOAD','DYLD_INSERT_LIBRARIES') if os.environ.get(k)]; print('clean' if not bad else bad); sys.exit(1 if bad else 0)"`
		recEnv, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, TestCmd: envCheckCmd, KeyDir: keyDir, OutDir: outDir})
		if err != nil || recEnv.Verdict != "PASS" || recEnv.TestExitCode != 0 {
			t.Fatalf("干净子进程未能剥离注入环境变量: rec=%+v err=%v", recEnv, err)
		}
		expOutSum := sha256.Sum256([]byte("clean\n"))
		if recEnv.TestOutputSHA256 != hex.EncodeToString(expOutSum[:]) {
			t.Fatalf("test_output_sha256 不匹配: got=%s want=%s", recEnv.TestOutputSHA256, hex.EncodeToString(expOutSum[:]))
		}
	})
	resetRepo(t, repoDir)

	// 6. 反例 5: > 1 MB 超大填充文件分块流式密钥 + 隐写零宽/Bidi字符拦截（绝不回显明文）
	fakeSecret := "sk-" + "proj-" + "SyntheticPaddedSecretToken9876543210"
	padded := strings.Repeat("# padding comment line to test chunked streaming scan\n", 26000) + // ~1.4 MB
		"API_KEY = '" + fakeSecret + "'\n"
	mustWrite(t, filepath.Join(repoDir, "huge_padded.py"), padded)
	runCmd(t, repoDir, "git", "add", "huge_padded.py")
	recPad, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
	if recPad.Verdict != "BLOCK" {
		t.Fatalf("未拦住 >1MB 超大填充文件中的明文密钥: %+v", recPad.Items)
	}
	for _, outFile := range []string{"receipt.json", "pr-comment.md", "receipt.html"} {
		b, _ := os.ReadFile(filepath.Join(outDir, outFile))
		if strings.Contains(string(b), fakeSecret) {
			t.Fatalf("安全红线违规: %s 泄露了明文密钥", outFile)
		}
	}
	resetRepoCleanUntracked(t, repoDir)

	for _, stealth := range []string{"\u200B", "\u200C", "\u200D", "\uFEFF", "\u202E"} {
		mustWrite(t, filepath.Join(repoDir, "matcher.py"),
			"def score_user(profile):\n    cache_text_embeddings(profile)\n    tag = 'ok"+stealth+"'\n    return {'skin_tone': tag, 'ethnicity': 'x'}\n")
		runCmd(t, repoDir, "git", "add", "matcher.py")
		recStealth, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: keyDir, OutDir: outDir})
		if recStealth.Verdict != "BLOCK" {
			t.Fatalf("未拦住隐写 Unicode 字符 (%U): %+v", []rune(stealth)[0], recStealth.Items)
		}
		resetRepo(t, repoDir)
	}

	// 7. 反例 6: 同家族自审 + 上游 HTTP 200 stop_reason=refusal + 模型降级/不一致拦截
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"# review test\ndef score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity')}\n")
	runCmd(t, repoDir, "git", "add", "matcher.py")

	recSelf, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, BuilderOverride: "claude", Reviewer: "claude", KeyDir: keyDir, OutDir: outDir})
	if recSelf.Verdict != "BLOCK" {
		t.Fatalf("未拦住同家族模型自审: %+v", recSelf.Items)
	}
	recRefusal, _ := ExecuteCheck(CheckOptions{
		RepoDir:     repoDir,
		Reviewer:    "codex",
		ReviewerCmd: `printf '{"status_code":200,"stop_reason":"refusal","content":[]}'`,
		KeyDir:      keyDir,
		OutDir:      outDir,
	})
	if recRefusal.Verdict != "BLOCK" {
		t.Fatalf("未拦住 HTTP 200 stop_reason=refusal 空包拒答: %+v", recRefusal.Items)
	}
	recDowngrade, _ := ExecuteCheck(CheckOptions{
		RepoDir:               repoDir,
		BuilderOverride:       "claude",
		Reviewer:              "codex",
		ExpectedReviewerModel: "gpt-5.3-codex",
		ReviewerCmd:           `printf '{"model":"gpt-4o-mini","verdict":"PASS","reason":"ok"}'`,
		KeyDir:                keyDir,
		OutDir:                outDir,
	})
	if recDowngrade.Verdict != "BLOCK" {
		t.Fatalf("未拦住上游模型偷偷降级/不一致: %+v", recDowngrade.Items)
	}

	// 8. 双轨公证模式: 无独立 CI 环境变量禁止 --notary-mode=ci; 合法 CI 变量才签发 ISOLATED_CI_NOTARY
	if _, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, NotaryMode: "ci", KeyDir: keyDir, OutDir: outDir}); err == nil {
		t.Fatal("本机无 CI 环境变量时竟然允许签发 --notary-mode=ci")
	}

	t.Setenv("GITHUB_ACTIONS", "true")
	recCI, err := ExecuteCheck(CheckOptions{
		RepoDir:               repoDir,
		NotaryMode:            "ci",
		BuilderOverride:       "claude",
		Reviewer:              "codex",
		ExpectedReviewerModel: "gpt-5.3-codex",
		ReviewerCmd:           `printf '{"model":"gpt-5.3-codex","verdict":"PASS","reason":"已对照规格文档逐条复核通过"}'`,
		TestCmd:               `python3 -c "print('ci-pass')"`,
		KeyDir:                keyDir,
		OutDir:                outDir,
	})
	if err != nil || recCI.Verdict != "PASS" || recCI.TrustTier != TrustTierCI || recCI.NotaryProvider != "github-actions" {
		t.Fatalf("CI 隔离公证单签发异常: rec=%+v err=%v", recCI, err)
	}

	// 六元防重放与篡改拦截
	pubBytes, _ := os.ReadFile(filepath.Join(keyDir, "ed25519.pub"))
	pubHex := strings.TrimSpace(string(pubBytes))
	if err := VerifyReceiptWithOptions(recCI, VerifyOptions{
		PinnedPublicKeyHex:    pubHex,
		ExpectedProjectName:   recCI.ProjectName,
		ExpectedHeadCommitSHA: recCI.HeadCommitSHA,
		ExpectedDiffSHA256:    recCI.DiffSHA256,
		ExpectedSpecSHA256:    recCI.SpecSHA256,
		RequireCINotary:       true,
	}); err != nil {
		t.Fatalf("合法六元绑定 CI 验货单验签失败: %v", err)
	}
	if err := VerifyReceiptWithOptions(recCI, VerifyOptions{
		PinnedPublicKeyHex:    pubHex,
		ExpectedHeadCommitSHA: "0000000000000000000000000000000000000000",
	}); err == nil {
		t.Fatal("未能拦截拿旧提交验货单重放顶新账")
	}
	if err := VerifyReceiptWithOptions(recCI, VerifyOptions{
		PinnedPublicKeyHex: pubHex,
		ExpectedSpecSHA256: "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
	}); err == nil {
		t.Fatal("未能拦截规格文档变更后的旧单重放")
	}

	tampered := *recCI
	tampered.TestExitCode = 99
	if err := VerifyReceipt(&tampered, pubHex); err == nil {
		t.Fatal("篡改 1 个字段竟然通过 Ed25519 验签")
	}

	rogueDir := filepath.Join(t.TempDir(), "rogue")
	roguePriv, _, _ := LoadOrCreatePrivateKey(rogueDir)
	_ = SignReceipt(&tampered, roguePriv)
	if err := VerifyReceipt(&tampered, pubHex); err == nil {
		t.Fatal("替换攻击者公钥重签的假验货单未能被固定公钥识别拦截")
	}

	// 检查 pr-comment.md 与 receipt.html 零旧名残留
	prMD, err := os.ReadFile(filepath.Join(outDir, "pr-comment.md"))
	if err != nil || !strings.Contains(string(prMD), "ISOLATED_CI_NOTARY") {
		t.Fatalf("pr-comment.md 未正确生成: err=%v", err)
	}
	htmlBytes, err := os.ReadFile(filepath.Join(outDir, "receipt.html"))
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlBytes)
	if !strings.Contains(htmlStr, "红岩 RedCrag · AI 代码验货单") {
		t.Fatal("receipt.html 缺少红岩 RedCrag 标题")
	}
	if !strings.Contains(htmlStr, `class="brand-lockup"`) || !strings.Contains(htmlStr, "data:image/webp;base64,") || strings.Contains(htmlStr, "<polygon") {
		t.Fatal("receipt.html 未正确嵌入原版红岩 WebP 横版徽标或残留手画多边形")
	}
	for _, banned := range []string{"天将盾", "公文", "tjs"} {
		if strings.Contains(htmlStr, banned) || strings.Contains(string(prMD), banned) {
			t.Fatalf("输出产物中残留禁止旧名 %q", banned)
		}
	}

	// 本地模式必须醒目标注“本地自查单 · 未经独立后台公证”并通过 Node.js 实测内嵌离线 JS 验签脚本
	t.Setenv("GITHUB_ACTIONS", "")
	localOut := filepath.Join(t.TempDir(), "local-out")
	recLocal, err := ExecuteCheck(CheckOptions{
		RepoDir:    repoDir,
		NotaryMode: "local",
		TestCmd:    `python3 -c "print('local-ok')"`,
		KeyDir:     keyDir,
		OutDir:     localOut,
	})
	if err != nil || recLocal.TrustTier != TrustTierLocal {
		t.Fatalf("本地自查单签发失败: %+v err=%v", recLocal, err)
	}
	verifyEmbeddedHTMLScriptWithNode(t, filepath.Join(localOut, "receipt.html"))
}

func verifyEmbeddedHTMLScriptWithNode(t *testing.T, htmlPath string) {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		t.Fatalf("缺少 node 运行时以实测 receipt.html 离线验签脚本: %v", err)
	}
	rawHTML, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	htmlText := string(rawHTML)
	const dataPrefix = `<script id="redcrag-receipt-data" type="application/json">`
	dStart := strings.Index(htmlText, dataPrefix)
	if dStart < 0 {
		t.Fatal("receipt.html 缺少 #redcrag-receipt-data JSON 信封")
	}
	dEnd := strings.Index(htmlText[dStart+len(dataPrefix):], `</script>`)
	jsonPayload := htmlText[dStart+len(dataPrefix) : dStart+len(dataPrefix)+dEnd]

	afterData := htmlText[dStart+len(dataPrefix)+dEnd+len(`</script>`):]
	sStart := strings.Index(afterData, `<script>`)
	sEnd := strings.Index(afterData, `</script>`)
	if sStart < 0 || sEnd < sStart {
		t.Fatal("receipt.html 缺少内嵌 JS 验签脚本")
	}
	jsCode := afterData[sStart+len(`<script>`) : sEnd]

	tmpDir := t.TempDir()
	verifierJS := filepath.Join(tmpDir, "verifier.js")
	if err := os.WriteFile(verifierJS, []byte(jsCode), 0o644); err != nil {
		t.Fatal(err)
	}
	runnerJS := filepath.Join(tmpDir, "run_check.js")
	driver := `
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const { verifyReceiptEnvelope } = require('./verifier.js');

function runInDom(jsSource, rawJson, disableSubtle) {
  const nodes = {};
  const ids = [
    'rc-verdict-pill', 'rc-verify-banner', 'rc-verify-text', 'rc-verify-engine',
    'rc-trust-banner', 'rc-protected-body', 'rc-meta-grid', 'rc-items-body',
    'rc-files-box', 'rc-crypto-footer', 'redcrag-receipt-data'
  ];
  function makeNode(tag) {
    const cls = new Set();
    return {
      tagName: tag,
      className: '',
      textContent: '',
      colSpan: 1,
      children: [],
      classList: { add: (c) => cls.add(c), has: (c) => cls.has(c) },
      appendChild: function (ch) { this.children.push(ch); return ch; }
    };
  }
  for (const id of ids) nodes[id] = makeNode('div');
  nodes['redcrag-receipt-data'].textContent = rawJson;
  let domCb = null;
  const ctx = {
    Uint8Array, Uint32Array, Array, DataView, TextEncoder, BigInt, JSON, Math, Number, String, Object, Error, Set,
    crypto: disableSubtle ? undefined : globalThis.crypto,
    document: {
      readyState: 'loading',
      getElementById: (id) => nodes[id] || null,
      createElement: (tag) => makeNode(tag),
      addEventListener: (_ev, fn) => { domCb = fn; }
    }
  };
  vm.runInNewContext(jsSource, ctx);
  assert(typeof domCb === 'function', 'DOMContentLoaded listener missing');
  return domCb().then(() => nodes);
}

(async () => {
  const validJson = fs.readFileSync(process.argv[2], 'utf8');
  const jsSource = fs.readFileSync(process.argv[3], 'utf8');

  // 1. Default engine (WebCrypto if available)
  const r1 = await verifyReceiptEnvelope(validJson);
  assert.strictEqual(r1.valid, true, 'WebCrypto/default verify failed: ' + JSON.stringify(r1));
  // 2. Forced pure JS BigInt RFC 8032 Ed25519 fallback (simulates file:// without crypto.subtle)
  const r2 = await verifyReceiptEnvelope(validJson, { forcePureJS: true });
  assert.strictEqual(r2.valid, true, 'Pure JS BigInt Ed25519 verify failed: ' + JSON.stringify(r2));
  assert.strictEqual(r2.engine, 'Pure JS BigInt RFC 8032 Ed25519');

  // 3. Full DOM simulation (file:// without crypto.subtle) on genuine receipt (unpinned)
  const domOk = await runInDom(jsSource, validJson, true);
  assert.strictEqual(domOk['rc-verify-text'].textContent, '✓ 单据内部签名完整（未核对团队公钥，请粘贴团队 CI 公钥钉扎防伪）');
  assert(domOk['rc-trust-banner'].textContent.includes('本地自查单 · 未经独立后台公证'));
  assert(domOk['rc-items-body'].children.length >= 4, 'Expected dynamic table rows');

  // 3b. Pubkey pinning verification (matching vs mismatched pubkey)
  const parsedValid = JSON.parse(validJson);
  const rPinOk = await verifyReceiptEnvelope(validJson, { forcePureJS: true, pinnedPublicKeyHex: parsedValid.public_key_hex });
  assert.strictEqual(rPinOk.valid, true);
  assert.strictEqual(rPinOk.pinned, true);
  const wrongPub = (parsedValid.public_key_hex[0] === 'a' ? 'b' : 'a') + parsedValid.public_key_hex.slice(1);
  const rPinBad = await verifyReceiptEnvelope(validJson, { forcePureJS: true, pinnedPublicKeyHex: wrongPub });
  assert.strictEqual(rPinBad.valid, false);
  assert.strictEqual(rPinBad.pinMismatch, true);

  // 4. Tamper exactly 1 byte in JSON payload and run full DOM verification
  const idx = validJson.indexOf('"LOCAL_SELF_CHECK"');
  assert(idx > 0);
  const tampered1 = validJson.slice(0, idx + 2) + 'X' + validJson.slice(idx + 3);
  const r3 = await verifyReceiptEnvelope(tampered1, { forcePureJS: true });
  assert.strictEqual(r3.valid, false, '1-byte payload tamper was not detected!');
  const domTamper = await runInDom(jsSource, tampered1, true);
  assert.strictEqual(domTamper['rc-verify-text'].textContent, '✗ 警告：验货单内容或签名已被篡改，验签失效');
  assert(domTamper['rc-protected-body'].classList.has('muted-hidden'));

  // 5. Tamper 1 hex char in signature_hex
  const obj = JSON.parse(validJson);
  const firstHex = obj.signature_hex[0];
  obj.signature_hex = (firstHex === 'a' ? 'b' : 'a') + obj.signature_hex.slice(1);
  const r4 = await verifyReceiptEnvelope(JSON.stringify(obj), { forcePureJS: true });
  assert.strictEqual(r4.valid, false, '1-byte signature tamper was not detected!');

  // 6. Tamper can_self_approve -> true
  const obj2 = JSON.parse(validJson);
  obj2.can_self_approve = true;
  let threw = false;
  try {
    await verifyReceiptEnvelope(JSON.stringify(obj2), { forcePureJS: true });
  } catch (_e) {
    threw = true;
  }
  assert.strictEqual(threw, true, 'can_self_approve=true was not rejected!');

  console.log('JS_OFFLINE_VERIFY_OK engine=' + r2.engine + ' banner=' + domOk['rc-verify-text'].textContent + ' tamper=' + domTamper['rc-verify-text'].textContent);
})().catch((e) => { console.error(e); process.exit(1); });
`
	if err := os.WriteFile(runnerJS, []byte(driver), 0o644); err != nil {
		t.Fatal(err)
	}
	jsonFile := filepath.Join(tmpDir, "payload.json")
	if err := os.WriteFile(jsonFile, []byte(jsonPayload), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("node", runnerJS, jsonFile, verifierJS).CombinedOutput()
	if err != nil {
		t.Fatalf("Node.js 实测 receipt.html 离线验签脚本失败: %v\n%s", err, string(out))
	}
	t.Logf("Node.js 离线验签实测输出: %s", strings.TrimSpace(string(out)))
	if !strings.Contains(string(out), "JS_OFFLINE_VERIFY_OK") {
		t.Fatalf("Node.js 输出未包含成功标记: %s", string(out))
	}
	var _ = json.Marshal
}

func TestCLIAndBoundaryEdgeCases(t *testing.T) {
	t.Setenv("GITHUB_ACTIONS", "")
	t.Setenv("GITLAB_CI", "")
	t.Setenv("BUILDKITE", "")
	t.Setenv("CIRCLECI", "")
	t.Setenv("TF_BUILD", "")
	t.Setenv("JENKINS_URL", "")

	repoDir, _, outDir := initTestRepo(t, []string{"skin_tone", "cache_text_embeddings"})

	// Test standalone keygen + custom spec + chunk boundary secret
	standaloneKeys := filepath.Join(t.TempDir(), "standalone-keys")
	if err := cmdKeygen([]string{"--key-dir", standaloneKeys}); err != nil {
		t.Fatalf("cmdKeygen failed: %v", err)
	}

	// Secret split across 64KB chunk boundary (65536 - 10)
	padLen := 65536 - 10
	boundaryContent := strings.Repeat("a", padLen) + "\n-----BEGIN " + "EC PRIVATE KEY-----\n" + strings.Repeat("b", 200)
	mustWrite(t, filepath.Join(repoDir, "boundary.py"), boundaryContent)
	runCmd(t, repoDir, "git", "add", "boundary.py")
	recBound, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: standaloneKeys, OutDir: outDir})
	if recBound.Verdict != "BLOCK" {
		t.Fatalf("未拦住跨越 64KB 块边界的私钥片段: %+v", recBound.Items)
	}
	resetRepoCleanUntracked(t, repoDir)

	// .env blocked while .env.example allowed
	mustWrite(t, filepath.Join(repoDir, ".env.production"), "TOKEN=demo\n")
	runCmd(t, repoDir, "git", "add", ".env.production")
	recEnvFile, _ := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: standaloneKeys, OutDir: outDir})
	if recEnvFile.Verdict != "BLOCK" {
		t.Fatalf("未拦住敏感 .env.production 文件: %+v", recEnvFile.Items)
	}
	resetRepoCleanUntracked(t, repoDir)

	mustWrite(t, filepath.Join(repoDir, ".env.example"), "PORT=8080\n")
	runCmd(t, repoDir, "git", "add", ".env.example")
	recEx, err := ExecuteCheck(CheckOptions{RepoDir: repoDir, KeyDir: standaloneKeys, OutDir: outDir})
	if err != nil || recEx.Verdict != "PASS" {
		t.Fatalf(".env.example 模板文件不应被误拦: %+v err=%v", recEx, err)
	}
	resetRepoCleanUntracked(t, repoDir)

	// Custom --spec + GITLAB_CI=true + cmdVerify CLI
	mustWrite(t, filepath.Join(repoDir, "SPEC.md"), "# 交付规格\n- 严禁删减核心字段\n")
	mustWrite(t, filepath.Join(repoDir, "matcher.py"),
		"# spec update\ndef score_user(profile):\n    cache_text_embeddings(profile)\n    return {'skin_tone': profile.get('skin_tone'), 'ethnicity': profile.get('ethnicity')}\n")
	runCmd(t, repoDir, "git", "add", "SPEC.md", "matcher.py")

	t.Setenv("GITLAB_CI", "true")
	if err := cmdCheck([]string{
		"--repo", repoDir,
		"--spec", "SPEC.md",
		"--notary-mode", "ci",
		"--key-dir", standaloneKeys,
		"--out-dir", outDir,
	}); err != nil {
		t.Fatalf("cmdCheck GITLAB_CI failed: %v", err)
	}
	rawRec, err := os.ReadFile(filepath.Join(outDir, "receipt.json"))
	if err != nil {
		t.Fatal(err)
	}
	var glRec Receipt
	if err := json.Unmarshal(rawRec, &glRec); err != nil {
		t.Fatal(err)
	}
	if glRec.TrustTier != TrustTierCI || glRec.NotaryProvider != "gitlab-ci" || len(glRec.SpecFiles) != 1 || glRec.SpecFiles[0] != "SPEC.md" {
		t.Fatalf("GITLAB_CI / --spec 元数据异常: %+v", glRec)
	}
	if err := cmdVerify([]string{
		filepath.Join(outDir, "receipt.json"),
		"--pub", filepath.Join(standaloneKeys, "ed25519.pub"),
		"--expect-head", glRec.HeadCommitSHA,
		"--expect-spec", glRec.SpecSHA256,
		"--require-ci",
	}); err != nil {
		t.Fatalf("cmdVerify CLI failed: %v", err)
	}
}

func resetRepo(t *testing.T, repoDir string) {
	t.Helper()
	runCmd(t, repoDir, "git", "reset", "HEAD")
	runCmd(t, repoDir, "git", "checkout", "--", ".")
}

func resetRepoCleanUntracked(t *testing.T, repoDir string) {
	t.Helper()
	runCmd(t, repoDir, "git", "reset", "HEAD")
	runCmd(t, repoDir, "git", "checkout", "--", ".")
	runCmd(t, repoDir, "git", "clean", "-fd")
}

func runCmd(t *testing.T, dir, name string, args ...string) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, string(out))
	}
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
