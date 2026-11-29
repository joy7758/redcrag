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
	case "preflight":
		err = cmdPreflight(os.Args[2:])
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
	fmt.Fprintf(os.Stderr, "红岩实测 RedCrag (%s) v%s — 开源安全实测预检与 AI 代码防伪验货单\n", cmdName, RedCragVersion)
	fmt.Fprintf(os.Stderr, "用法: %s <preflight|keygen|init|check|verify|version> [参数]\n", cmdName)
}

func cmdPreflight(args []string) error {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	repo := fs.String("repo", ".", "待自测的开源项目目录（严格只读，绝不执行被测代码，不签发官星）")
	profile := fs.String("profile", "cli", "项目形态模板（cli|skill）")
	format := fs.String("format", "text", "输出格式（text|json）")
	outPath := fs.String("out", "", "可选：将预检 JSON 报告原子写入指定文件路径（禁止穿透符号链接）")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fmtMode := strings.ToLower(strings.TrimSpace(*format))
	if fmtMode != "text" && fmtMode != "json" {
		return fmt.Errorf("未知 --format=%s（仅支持 text 或 json）", *format)
	}
	var (
		absOut            string
		forbiddenRepoInfo os.FileInfo
	)
	if strings.TrimSpace(*outPath) != "" {
		resolvedOut, err := filepath.Abs(*outPath)
		if err != nil {
			return err
		}
		repoInfo, err := ensureOutPathOutsideRepo(*repo, resolvedOut)
		if err != nil {
			return err
		}
		absOut = resolvedOut
		forbiddenRepoInfo = repoInfo
	}
	rep, err := RunPreflight(*repo, *profile)
	if err != nil {
		return err
	}
	jb, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if absOut != "" {
		if err := writeFileAnchoredNoSymlink(absOut, forbiddenRepoInfo, append(jb, '\n'), 0o644); err != nil {
			return err
		}
	}
	if fmtMode == "json" {
		fmt.Println(string(jb))
		return nil
	}
	fmt.Print(FormatPreflightText(rep))
	return nil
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
	builder := fs.String("builder", "claude", "主力写码 AI 家族（claude|codex|gemini|cursor）")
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
	if err := writeFileSafeNoSymlink(filepath.Join(absRepo, ".redcrag-rules.json"), append(rulesBytes, '\n'), 0o644); err != nil {
		return err
	}
	if hookPath := resolvePreCommitHookPath(absRepo); hookPath != "" {
		if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
			return err
		}
		hookScript := "#!/bin/sh\nset -e\nROOT=\"$(git rev-parse --show-toplevel)\"\nif command -v rc >/dev/null 2>&1; then\n  rc check --repo \"$ROOT\"\nelif command -v redcrag >/dev/null 2>&1; then\n  redcrag check --repo \"$ROOT\"\nelse\n  echo \"redcrag: 未在 PATH 找到 rc 或 redcrag\" >&2\n  exit 1\nfi\n"
		if err := writeFileSafeNoSymlink(hookPath, []byte(hookScript), 0o755); err != nil {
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
	allowRulesUpdate := fs.Bool("allow-rules-update", false, "显式允许本次提交修改 .redcrag-rules.json 或基准规格文档")
	testCmd := fs.String("test-cmd", "", "交活时在干净子进程中必须真实跑过的测试命令")
	builder := fs.String("builder", "", "覆盖主力施工 AI 家族（claude|codex|gemini|cursor）")
	reviewer := fs.String("reviewer", "none", "交叉验货 AI（none|auto|codex|gemini|claude|cursor）")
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
		AllowRulesUpdate:      *allowRulesUpdate,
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
	allowBlocked := fs.Bool("allow-blocked", false, "允许在验货单结论为 BLOCK 时仍以 0 退出（默认仅 PASS 返回 0）")
	allowSelfSigned := fs.Bool("allow-self-signed", false, "显式允许未钉扎团队公钥的自签验真（仅限开发者本机自检，正式验收请务必传入 --pub）")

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
		if arg == "--" {
			if i+1 < len(args) {
				positional = append(positional, args[i+1:]...)
			}
			break
		}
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
	pubFlagProvided := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "pub" {
			pubFlagProvided = true
		}
	})
	if len(positional) != 1 {
		return errors.New("请指定唯一的待核验 receipt.json 路径")
	}
	if !pubFlagProvided && !*allowSelfSigned {
		return errors.New("安全拦截：默认必须通过 --pub <团队公钥.pub> 钉扎可信公钥，防止自签自验伪造单据（仅开发者本机自检可显式传入 --allow-self-signed）")
	}
	raw, err := os.ReadFile(positional[0])
	if err != nil {
		return err
	}
	rec, err := UnmarshalStrictReceipt(raw)
	if err != nil {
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
	if err := VerifyReceiptWithOptions(rec, VerifyOptions{
		PinnedPublicKeyHex:    pinnedPub,
		RequirePinnedPub:      pubFlagProvided,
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
	if rec.Verdict != "PASS" && !*allowBlocked {
		return fmt.Errorf("验签真实有效但核验结论为 %s（拒绝默认放行；如需仅核验签名真实性请显式传入 --allow-blocked）", rec.Verdict)
	}
	return nil
}

type CheckOptions struct {
	RepoDir               string
	SpecPath              string
	NotaryMode            string
	AllowTestUpdate       bool
	AllowRulesUpdate      bool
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

	diffText, changedFiles, fromHEAD, headMsg, err := collectGitDiff(opt.RepoDir)
	if err != nil {
		return nil, err
	}
	diffSum := sha256.Sum256([]byte(diffText))
	headSHA := resolveHeadCommitSHA(opt.RepoDir)

	rules, err := loadRulesForCheck(opt.RepoDir, opt.SpecPath, fromHEAD)
	if err != nil {
		return nil, err
	}
	if opt.BuilderOverride != "" {
		rules.BuilderFamily = opt.BuilderOverride
	}

	items, _ := runHardLocks(opt.RepoDir, diffText, changedFiles, rules, opt, fromHEAD, headMsg)

	hardLockBlocked := false
	for _, it := range items {
		if it.Status == "BLOCK" {
			hardLockBlocked = true
			break
		}
	}

	testExit := 0
	testOutSHA := ""
	if hardLockBlocked {
		items = append(items, CheckItem{Code: "REAL_TEST", Title: "干净子进程测试复跑", Status: "SKIPPED", Summary: "前置硬门禁已拦截（含考卷/规则/密钥/越界风险），已中止执行仓库测试命令以防风险扩散"})
	} else if strings.TrimSpace(opt.TestCmd) != "" {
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

	var revFamily string
	var revItem CheckItem
	if hardLockBlocked {
		revFamily = "none"
		revItem = CheckItem{
			Code:    "CROSS_REVIEW",
			Title:   "跨家 AI 交叉验货",
			Status:  "SKIPPED",
			Summary: "前置硬门禁已拦截（含考卷/规则/密钥/越界风险），已中止外发至外部评审模型以防泄密",
		}
	} else {
		revFamily, revItem = runCrossReview(opt, rules, diffText, changedFiles, fromHEAD, testExit)
	}
	items = append(items, revItem)

	verdict := "PASS"
	for _, it := range items {
		if it.Status == "BLOCK" {
			verdict = "BLOCK"
			break
		}
	}

	if err := ensureSafeDirWithinRepo(opt.RepoDir, opt.OutDir); err != nil {
		return nil, err
	}
	if err := ensureSafeDirWithinRepo(opt.RepoDir, opt.KeyDir); err != nil {
		return nil, err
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
	if st, serr := os.Lstat(opt.OutDir); serr == nil && st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("输出目录不得为符号链接，已按安全红线拒绝写入")
	}
	if err := os.MkdirAll(opt.OutDir, 0o755); err != nil {
		return nil, err
	}
	jb, _ := json.MarshalIndent(rec, "", "  ")
	if err := writeFileSafeNoSymlink(filepath.Join(opt.OutDir, "receipt.json"), append(jb, '\n'), 0o644); err != nil {
		return nil, err
	}
	if err := writeFileSafeNoSymlink(filepath.Join(opt.OutDir, "pr-comment.md"), []byte(RenderPRCommentMD(rec)), 0o644); err != nil {
		return nil, err
	}
	if err := writeFileSafeNoSymlink(filepath.Join(opt.OutDir, "receipt.html"), []byte(RenderReceiptHTML(rec)), 0o644); err != nil {
		return nil, err
	}
	return rec, nil
}

func writeFileSafeNoSymlink(path string, data []byte, perm os.FileMode) error {
	parent := filepath.Dir(path)
	if st, err := os.Lstat(parent); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝写入符号链接目录: %s", parent)
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝覆盖符号链接目标文件: %s", path)
	}
	tmp, err := os.CreateTemp(parent, ".redcrag-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if st, err := os.Lstat(path); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝覆盖符号链接目标文件: %s", path)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func ensureSafeDirWithinRepo(repoDir, dir string) error {
	if st, err := os.Lstat(dir); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝使用符号链接目录: %s", dir)
	}
	if strings.TrimSpace(repoDir) == "" {
		return nil
	}
	absRepo, err1 := filepath.Abs(repoDir)
	absDir, err2 := filepath.Abs(dir)
	if err1 != nil || err2 != nil {
		return nil
	}
	if !isWithinRoot(absRepo, absDir) {
		return nil
	}
	realRepo, rerr := filepath.EvalSymlinks(absRepo)
	if rerr != nil {
		realRepo = absRepo
	}
	cur := absDir
	for {
		if _, lerr := os.Lstat(cur); lerr == nil {
			resolved, eerr := filepath.EvalSymlinks(cur)
			if eerr != nil || !isWithinRoot(realRepo, resolved) {
				return fmt.Errorf("仓库内目录包含越界符号链接: %s", dir)
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur || !isWithinRoot(absRepo, parent) {
			break
		}
		cur = parent
	}
	return nil
}

func resolvePreCommitHookPath(repoDir string) string {
	out, err := runGit(repoDir, "rev-parse", "--git-path", "hooks/pre-commit")
	if err == nil {
		p := strings.TrimSpace(out)
		if p != "" {
			if !filepath.IsAbs(p) {
				p = filepath.Join(repoDir, filepath.FromSlash(p))
			}
			return filepath.Clean(p)
		}
	}
	hooksDir := filepath.Join(repoDir, ".git", "hooks")
	if st, serr := os.Stat(hooksDir); serr == nil && st.IsDir() {
		return filepath.Join(hooksDir, "pre-commit")
	}
	return ""
}
