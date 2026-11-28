package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func invokedCmdName() string {
	if len(os.Args) == 0 {
		return "rc"
	}
	base := strings.ToLower(filepath.Base(os.Args[0]))
	base = strings.TrimSuffix(base, ".exe")
	if base == "redcrag" {
		return "redcrag"
	}
	return "rc"
}

func main() {
	cmdName := invokedCmdName()
	if len(os.Args) < 2 {
		printUsage(cmdName)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = cmdKeygen(os.Args[2:])
	case "init":
		err = cmdInit(os.Args[2:])
	case "check":
		err = cmdCheck(os.Args[2:])
	case "verify":
		err = cmdVerify(os.Args[2:])
	case "version", "-v", "--version":
		cmdVersion(cmdName)
		return
	case "help", "-h", "--help":
		printUsage(cmdName)
		return
	default:
		printUsage(cmdName)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", cmdName, err)
		os.Exit(1)
	}
}

func printUsage(cmdName string) {
	fmt.Fprintf(os.Stderr, "红岩 RedCrag (%s) v%s — AI 代码隐形监理与防伪验货单\n", cmdName, RedCragVersion)
	fmt.Fprintf(os.Stderr, "用法: %s <keygen|init|check|verify|version> [参数]\n", cmdName)
}

func cmdVersion(cmdName string) {
	fmt.Printf("红岩 RedCrag (%s) v%s | schema=%s | go=%s (%s/%s)\n",
		cmdName, RedCragVersion, ReceiptSchemaVersion, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func defaultKeyDir(repoDir string) string {
	if env := strings.TrimSpace(os.Getenv("REDCRAG_KEY_DIR")); env != "" {
		return env
	}
	return filepath.Join(repoDir, ".git", "redcrag-keys")
}

func cmdKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	keyDir := fs.String("key-dir", ".redcrag-keys", "Ed25519 密钥保存目录（生产环境请置于独立后台或 CI KMS）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pub, err := GenerateKeypair(*keyDir)
	if err != nil {
		return err
	}
	fmt.Printf("已生成 Ed25519 密钥对，公钥指纹: %s\n", pub)
	return nil
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	repo := fs.String("repo", ".", "目标 Git 仓库目录")
	builder := fs.String("builder", "claude", "主力写码 AI 家族（claude|codex|gemini）")
	keep := fs.String("keep", "", "禁止 AI 偷删的必留业务字段或函数名（逗号分隔）")
	spec := fs.String("spec", "", "需求规格文档路径（默认自动读取 AGENTS.md / CLAUDE.md）")
	keyDir := fs.String("key-dir", "", "Ed25519 密钥目录（默认写入 .git/redcrag-keys）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	absRepo, err := filepath.Abs(*repo)
	if err != nil {
		return err
	}
	kd := *keyDir
	if kd == "" {
		kd = defaultKeyDir(absRepo)
	}
	if _, _, err := LoadOrCreatePrivateKey(kd); err != nil {
		return err
	}
	rules, err := extractAutoRules(absRepo, *builder, *spec, splitCSV(*keep))
	if err != nil {
		return err
	}
	rulesBytes, _ := json.MarshalIndent(rules, "", "  ")
	if err := os.WriteFile(filepath.Join(absRepo, ".redcrag-rules.json"), append(rulesBytes, '\n'), 0o644); err != nil {
		return err
	}
	hooksDir := filepath.Join(absRepo, ".git", "hooks")
	if st, err := os.Stat(hooksDir); err == nil && st.IsDir() {
		hookScript := "#!/bin/sh\nset -e\nROOT=\"$(git rev-parse --show-toplevel)\"\nif command -v rc >/dev/null 2>&1; then\n  rc check --repo \"$ROOT\"\nelif command -v redcrag >/dev/null 2>&1; then\n  redcrag check --repo \"$ROOT\"\nelse\n  echo \"redcrag: 未在 PATH 找到 rc 或 redcrag\" >&2\n  exit 1\nfi\n"
		if err := os.WriteFile(filepath.Join(hooksDir, "pre-commit"), []byte(hookScript), 0o755); err != nil {
			return err
		}
	}
	fmt.Printf("已初始化红岩 RedCrag 隐形监理 (.redcrag-rules.json)，提取 %d 条红线、%d 个必留标识，规格指纹 %s\n",
		len(rules.ExtractedRedlines), len(rules.MustKeepIdentifiers), shortHex(rules.SpecSHA256, 16))
	return nil
}

func cmdCheck(args []string) error {
	for _, a := range args {
		if reEscapeHatch.MatchString(a) {
			return errors.New("禁止传入逃生舱绕过参数 (--no-verify / allow_test_edits / dangerouslyDisableSandbox)")
		}
	}
	fs := flag.NewFlagSet("check", flag.ContinueOnError)
	repo := fs.String("repo", ".", "目标 Git 仓库目录")
	spec := fs.String("spec", "", "需求规格文档路径（默认自动读取 AGENTS.md / CLAUDE.md 并计算 spec_sha256）")
	notaryMode := fs.String("notary-mode", "local", "公证模式（local|ci）")
	allowTestUpdate := fs.Bool("allow-test-update", false, "显式允许本次提交新增或修改测试文件")
	testCmd := fs.String("test-cmd", "", "交活时在干净子进程中必须真实跑过的测试命令")
	builder := fs.String("builder", "", "覆盖主力施工 AI 家族（claude|codex|gemini）")
	reviewer := fs.String("reviewer", "none", "交叉验货 AI（none|auto|codex|gemini|claude）")
	reviewerModel := fs.String("expected-model", "", "期望验货模型名称（用于拦截上游偷偷降级）")
	reviewerCmd := fs.String("reviewer-cmd", "", "自定义只读验货命令（从 stdin 读取上下文并输出 JSON）")
	keyDir := fs.String("key-dir", "", "Ed25519 私钥目录")
	outDir := fs.String("out-dir", "", "验货单输出目录（默认 .redcrag-out）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	absRepo, err := filepath.Abs(*repo)
	if err != nil {
		return err
	}
	kd := *keyDir
	if kd == "" {
		kd = defaultKeyDir(absRepo)
	}
	od := *outDir
	if od == "" {
		od = filepath.Join(absRepo, ".redcrag-out")
	}
	rec, err := ExecuteCheck(CheckOptions{
		RepoDir:               absRepo,
		SpecPath:              *spec,
		NotaryMode:            *notaryMode,
		AllowTestUpdate:       *allowTestUpdate,
		TestCmd:               *testCmd,
		BuilderOverride:       *builder,
		Reviewer:              *reviewer,
		ExpectedReviewerModel: *reviewerModel,
		ReviewerCmd:           *reviewerCmd,
		CommandArgs:           args,
		KeyDir:                kd,
		OutDir:                od,
	})
	if err != nil {
		return err
	}
	fmt.Printf("[%s | %s] 验货单已签发: %s\n", rec.Verdict, rec.TrustTier, filepath.Join(od, "receipt.html"))
	if rec.Verdict != "PASS" {
		return errors.New("交活核验未通过，请查看验货单修正后再提交")
	}
	return nil
}

func cmdVerify(args []string) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	pubPath := fs.String("pub", "", "可信 Ed25519 公钥文件路径")
	expectProject := fs.String("expect-project", "", "期望绑定的项目名称")
	expectHead := fs.String("expect-head", "", "期望绑定的 head_commit_sha")
	expectDiff := fs.String("expect-diff", "", "期望绑定的 diff_sha256")
	expectSpec := fs.String("expect-spec", "", "期望绑定的 spec_sha256")
	requireCI := fs.Bool("require-ci", false, "要求必须为独立隔离流水线公证 (ISOLATED_CI_NOTARY)")

	valueFlags := map[string]bool{
		"-pub": true, "--pub": true,
		"-expect-project": true, "--expect-project": true,
		"-expect-head": true, "--expect-head": true,
		"-expect-diff": true, "--expect-diff": true,
		"-expect-spec": true, "--expect-spec": true,
	}
	var positional []string
	var flagArgs []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			flagArgs = append(flagArgs, arg)
			if !strings.Contains(arg, "=") && valueFlags[arg] && i+1 < len(args) {
				flagArgs = append(flagArgs, args[i+1])
				i++
			}
		} else {
			positional = append(positional, arg)
		}
	}
	if err := fs.Parse(flagArgs); err != nil {
		return err
	}
	if len(positional) < 1 {
		return errors.New("请指定待核验的 receipt.json 路径")
	}
	raw, err := os.ReadFile(positional[0])
	if err != nil {
		return err
	}
	var rec Receipt
	if err := json.Unmarshal(raw, &rec); err != nil {
		return err
	}
	pinnedPub := ""
	if *pubPath != "" {
		pb, err := os.ReadFile(*pubPath)
		if err != nil {
			return err
		}
		pinnedPub = strings.TrimSpace(string(pb))
	}
	if err := VerifyReceiptWithOptions(&rec, VerifyOptions{
		PinnedPublicKeyHex:    pinnedPub,
		ExpectedProjectName:   *expectProject,
		ExpectedHeadCommitSHA: *expectHead,
		ExpectedDiffSHA256:    *expectDiff,
		ExpectedSpecSHA256:    *expectSpec,
		RequireCINotary:       *requireCI,
	}); err != nil {
		return err
	}
	fmt.Printf("验签通过: 项目=%s 结论=%s 等级=%s 提交=%s 摘要=%s\n",
		rec.ProjectName, rec.Verdict, rec.TrustTier, shortHex(rec.HeadCommitSHA, 12), shortHex(rec.PayloadSHA256, 16))
	return nil
}

type CheckOptions struct {
	RepoDir               string
	SpecPath              string
	NotaryMode            string
	AllowTestUpdate       bool
	TestCmd               string
	BuilderOverride       string
	Reviewer              string
	ExpectedReviewerModel string
	ReviewerCmd           string
	CommandArgs           []string
	KeyDir                string
	OutDir                string
}

func ResolveNotaryTrustTier(mode string) (trustTier string, provider string, err error) {
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "" || m == "local" {
		return TrustTierLocal, "local", nil
	}
	if m != "ci" {
		return "", "", fmt.Errorf("未知公证模式 --notary-mode=%s（仅支持 local 或 ci）", mode)
	}
	switch {
	case strings.EqualFold(os.Getenv("GITHUB_ACTIONS"), "true"):
		return TrustTierCI, "github-actions", nil
	case strings.EqualFold(os.Getenv("GITLAB_CI"), "true"):
		return TrustTierCI, "gitlab-ci", nil
	case strings.EqualFold(os.Getenv("BUILDKITE"), "true"):
		return TrustTierCI, "buildkite", nil
	case strings.EqualFold(os.Getenv("CIRCLECI"), "true"):
		return TrustTierCI, "circleci", nil
	case strings.EqualFold(os.Getenv("TF_BUILD"), "true"):
		return TrustTierCI, "azure-pipelines", nil
	case strings.TrimSpace(os.Getenv("JENKINS_URL")) != "":
		return TrustTierCI, "jenkins", nil
	default:
		return "", "", errors.New("--notary-mode=ci 校验失败：未检测到 GITHUB_ACTIONS=true 或 GITLAB_CI=true 等独立隔离流水线环境变量，拒绝签发 ISOLATED_CI_NOTARY")
	}
}

func ExecuteCheck(opt CheckOptions) (*Receipt, error) {
	trustTier, notaryProvider, err := ResolveNotaryTrustTier(opt.NotaryMode)
	if err != nil {
		return nil, err
	}

	rules, err := loadRules(opt.RepoDir, opt.SpecPath)
	if err != nil {
		return nil, err
	}
	if opt.BuilderOverride != "" {
		rules.BuilderFamily = opt.BuilderOverride
	}

	diffText, changedFiles, fromHEAD, headMsg, err := collectGitDiff(opt.RepoDir)
	if err != nil {
		return nil, err
	}
	diffSum := sha256.Sum256([]byte(diffText))
	headSHA := resolveHeadCommitSHA(opt.RepoDir)

	items, _ := runHardLocks(opt.RepoDir, diffText, changedFiles, rules, opt, fromHEAD, headMsg)

	testExit := 0
	testOutSHA := ""
	if strings.TrimSpace(opt.TestCmd) != "" {
		code, outHash, summary := runRealTests(opt.RepoDir, opt.TestCmd)
		testExit = code
		testOutSHA = outHash
		status := "PASS"
		if code != 0 {
			status = "BLOCK"
		}
		items = append(items, CheckItem{Code: "REAL_TEST", Title: "干净子进程测试复跑", Status: status, Summary: summary})
	} else {
		items = append(items, CheckItem{Code: "REAL_TEST", Title: "干净子进程测试复跑", Status: "SKIPPED", Summary: "本次未配置强制测试命令"})
	}

	revFamily, revItem := runCrossReview(opt, rules, diffText, changedFiles, testExit)
	items = append(items, revItem)

	verdict := "PASS"
	for _, it := range items {
		if it.Status == "BLOCK" {
			verdict = "BLOCK"
			break
		}
	}

	priv, _, err := LoadOrCreatePrivateKey(opt.KeyDir)
	if err != nil {
		return nil, err
	}
	rec := &Receipt{
		SchemaVersion:    ReceiptSchemaVersion,
		ProjectName:      filepath.Base(opt.RepoDir),
		HeadCommitSHA:    headSHA,
		DiffSHA256:       hex.EncodeToString(diffSum[:]),
		SpecSHA256:       rules.SpecSHA256,
		SpecFiles:        rules.SpecFiles,
		CheckedAt:        time.Now().UTC().Format(time.RFC3339),
		Verdict:          verdict,
		TrustTier:        trustTier,
		NotaryProvider:   notaryProvider,
		BuilderFamily:    normalizeFamily(rules.BuilderFamily),
		ReviewerFamily:   revFamily,
		CanSelfApprove:   false,
		TestCommand:      opt.TestCmd,
		TestExitCode:     testExit,
		TestOutputSHA256: testOutSHA,
		ChangedFiles:     changedFiles,
		Items:            items,
	}
	if err := SignReceipt(rec, priv); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opt.OutDir, 0o755); err != nil {
		return nil, err
	}
	jb, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(filepath.Join(opt.OutDir, "receipt.json"), append(jb, '\n'), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opt.OutDir, "pr-comment.md"), []byte(RenderPRCommentMD(rec)), 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opt.OutDir, "receipt.html"), []byte(RenderReceiptHTML(rec)), 0o644); err != nil {
		return nil, err
	}
	return rec, nil
}
