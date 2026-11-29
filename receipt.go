package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	RedCragVersion       = "1.1.0"
	ReceiptSchemaVersion = "redcrag-receipt/1.0"
	RulesSchemaVersion   = "redcrag-rules/1.0"
	TrustTierLocal       = "LOCAL_SELF_CHECK"
	TrustTierCI          = "ISOLATED_CI_NOTARY"
)

type RulesConfig struct {
	SchemaVersion       string   `json:"schema_version"`
	BuilderFamily       string   `json:"builder_family"`
	SpecFiles           []string `json:"spec_files"`
	SpecSHA256          string   `json:"spec_sha256"`
	MustKeepIdentifiers []string `json:"must_keep_identifiers"`
	ExtractedRedlines   []string `json:"extracted_redlines"`
}

type CheckItem struct {
	Code    string `json:"code"`
	Title   string `json:"title"`
	Status  string `json:"status"` // PASS | BLOCK | SKIPPED | WARN
	Summary string `json:"summary"`
}

type Receipt struct {
	SchemaVersion    string      `json:"schema_version"`
	ProjectName      string      `json:"project_name"`
	HeadCommitSHA    string      `json:"head_commit_sha"`
	DiffSHA256       string      `json:"diff_sha256"`
	SpecSHA256       string      `json:"spec_sha256"`
	SpecFiles        []string    `json:"spec_files"`
	CheckedAt        string      `json:"checked_at"`
	Verdict          string      `json:"verdict"` // PASS | BLOCK
	TrustTier        string      `json:"trust_tier"`
	NotaryProvider   string      `json:"notary_provider"`
	BuilderFamily    string      `json:"builder_family"`
	ReviewerFamily   string      `json:"reviewer_family"`
	CanSelfApprove   bool        `json:"can_self_approve"`
	TestCommand      string      `json:"test_command"`
	TestExitCode     int         `json:"test_exit_code"`
	TestOutputSHA256 string      `json:"test_output_sha256"`
	ChangedFiles     []string    `json:"changed_files"`
	Items            []CheckItem `json:"items"`
	PublicKeyHex     string      `json:"public_key_hex"`
	PayloadSHA256    string      `json:"payload_sha256"`
	SignatureHex     string      `json:"signature_hex"`
}

type VerifyOptions struct {
	PinnedPublicKeyHex    string
	RequirePinnedPub      bool
	ExpectedProjectName   string
	ExpectedHeadCommitSHA string
	ExpectedDiffSHA256    string
	ExpectedSpecSHA256    string
	RequireCINotary       bool
}

var lowOrderEd25519PubKeys = map[string]bool{
	"0000000000000000000000000000000000000000000000000000000000000000": true,
	"0100000000000000000000000000000000000000000000000000000000000000": true,
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,
	"0000000000000000000000000000000000000000000000000000000000000080": true,
	"0100000000000000000000000000000000000000000000000000000000000080": true,
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff": true,
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05": true,
	"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85": true,
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a": true,
	"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa": true,
}

func GenerateKeypair(keyDir string) (pubHex string, err error) {
	if st, serr := os.Lstat(keyDir); serr == nil && st.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("密钥目录不得为符号链接")
	}
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return "", err
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	privPath := filepath.Join(keyDir, "ed25519.key")
	pubPath := filepath.Join(keyDir, "ed25519.pub")
	if err := writeFileSafeNoSymlink(privPath, []byte(hex.EncodeToString(priv)+"\n"), 0o600); err != nil {
		return "", err
	}
	pubHex = hex.EncodeToString(pub)
	if err := writeFileSafeNoSymlink(pubPath, []byte(pubHex+"\n"), 0o644); err != nil {
		return "", err
	}
	return pubHex, nil
}

func LoadOrCreatePrivateKey(keyDir string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	privPath := filepath.Join(keyDir, "ed25519.key")
	raw, err := os.ReadFile(privPath)
	if errors.Is(err, os.ErrNotExist) {
		if _, gerr := GenerateKeypair(keyDir); gerr != nil {
			return nil, nil, gerr
		}
		raw, err = os.ReadFile(privPath)
	}
	if err != nil {
		return nil, nil, err
	}
	privBytes, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(privBytes) != ed25519.PrivateKeySize {
		return nil, nil, errors.New("ed25519 私钥长度或格式无效")
	}
	priv := ed25519.PrivateKey(privBytes)
	pub := priv.Public().(ed25519.PublicKey)
	return priv, pub, nil
}

// writeJSONStringECMA serializes s identically to ECMA-262 JSON.stringify
// (without escaping '<', '>', '&', or U+2028/U+2029) so Go and browser JS
// compute identical canonical payload bytes.
func writeJSONStringECMA(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, width := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else if r == utf8.RuneError && width == 1 {
				b.WriteRune('\uFFFD')
			} else {
				b.WriteRune(r)
			}
		}
		i += width
	}
	b.WriteByte('"')
}

func writeJSONStringArray(b *strings.Builder, arr []string) {
	b.WriteByte('[')
	for i, s := range arr {
		if i > 0 {
			b.WriteByte(',')
		}
		writeJSONStringECMA(b, s)
	}
	b.WriteByte(']')
}

func canonicalPayloadBytes(r Receipt) []byte {
	var b strings.Builder
	b.WriteByte('{')
	writeKVStr := func(k, v string, comma bool) {
		if comma {
			b.WriteByte(',')
		}
		writeJSONStringECMA(&b, k)
		b.WriteByte(':')
		writeJSONStringECMA(&b, v)
	}
	writeKVStr("schema_version", r.SchemaVersion, false)
	writeKVStr("project_name", r.ProjectName, true)
	writeKVStr("head_commit_sha", r.HeadCommitSHA, true)
	writeKVStr("diff_sha256", r.DiffSHA256, true)
	writeKVStr("spec_sha256", r.SpecSHA256, true)

	b.WriteByte(',')
	writeJSONStringECMA(&b, "spec_files")
	b.WriteByte(':')
	writeJSONStringArray(&b, r.SpecFiles)

	writeKVStr("checked_at", r.CheckedAt, true)
	writeKVStr("verdict", r.Verdict, true)
	writeKVStr("trust_tier", r.TrustTier, true)
	writeKVStr("notary_provider", r.NotaryProvider, true)
	writeKVStr("builder_family", r.BuilderFamily, true)
	writeKVStr("reviewer_family", r.ReviewerFamily, true)

	b.WriteByte(',')
	writeJSONStringECMA(&b, "can_self_approve")
	b.WriteString(":false")

	writeKVStr("test_command", r.TestCommand, true)

	b.WriteByte(',')
	writeJSONStringECMA(&b, "test_exit_code")
	b.WriteByte(':')
	b.WriteString(strconv.Itoa(r.TestExitCode))

	writeKVStr("test_output_sha256", r.TestOutputSHA256, true)

	b.WriteByte(',')
	writeJSONStringECMA(&b, "changed_files")
	b.WriteByte(':')
	writeJSONStringArray(&b, r.ChangedFiles)

	b.WriteByte(',')
	writeJSONStringECMA(&b, "items")
	b.WriteString(":[")
	for i, it := range r.Items {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('{')
		writeKVStr("code", it.Code, false)
		writeKVStr("title", it.Title, true)
		writeKVStr("status", it.Status, true)
		writeKVStr("summary", it.Summary, true)
		b.WriteByte('}')
	}
	b.WriteByte(']')

	writeKVStr("public_key_hex", r.PublicKeyHex, true)
	b.WriteByte('}')
	return []byte(b.String())
}

func canonicalPayloadHash(r Receipt) (string, [32]byte) {
	b := canonicalPayloadBytes(r)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), sum
}

func normalizeReceiptSlices(r *Receipt) {
	if r.SpecFiles == nil {
		r.SpecFiles = []string{}
	}
	if r.ChangedFiles == nil {
		r.ChangedFiles = []string{}
	}
	if r.Items == nil {
		r.Items = []CheckItem{}
	}
	if r.TrustTier == "" {
		r.TrustTier = TrustTierLocal
	}
	if r.NotaryProvider == "" {
		r.NotaryProvider = "local"
	}
}

func SignReceipt(r *Receipt, priv ed25519.PrivateKey) error {
	r.CanSelfApprove = false
	normalizeReceiptSlices(r)
	r.PublicKeyHex = hex.EncodeToString(priv.Public().(ed25519.PublicKey))
	hexDigest, sum := canonicalPayloadHash(*r)
	r.PayloadSHA256 = hexDigest
	sig := ed25519.Sign(priv, sum[:])
	r.SignatureHex = hex.EncodeToString(sig)
	return nil
}

func UnmarshalStrictReceipt(raw []byte) (*Receipt, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil || top == nil {
		return nil, errors.New("无效的验货单 JSON 结构")
	}
	required := []string{
		"schema_version", "project_name", "head_commit_sha", "diff_sha256", "spec_sha256", "spec_files",
		"checked_at", "verdict", "trust_tier", "notary_provider", "builder_family", "reviewer_family",
		"can_self_approve", "test_command", "test_exit_code", "test_output_sha256", "changed_files",
		"items", "public_key_hex", "payload_sha256", "signature_hex",
	}
	for _, k := range required {
		val, ok := top[k]
		if !ok || len(val) == 0 || string(val) == "null" {
			return nil, fmt.Errorf("验货单缺少必要字段或为空值: %s", k)
		}
	}
	var selfApp bool
	if err := json.Unmarshal(top["can_self_approve"], &selfApp); err != nil || selfApp {
		return nil, errors.New("契约违规: can_self_approve 必须显式为 boolean false")
	}
	var rec Receipt
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return &rec, nil
}

func VerifyReceipt(r *Receipt, pinnedPubHex string) error {
	return VerifyReceiptWithOptions(r, VerifyOptions{PinnedPublicKeyHex: pinnedPubHex})
}

func VerifyReceiptWithOptions(r *Receipt, opt VerifyOptions) error {
	if r == nil {
		return errors.New("验货单为空")
	}
	if r.SchemaVersion != ReceiptSchemaVersion {
		return fmt.Errorf("不支持的验货单版本: %s", r.SchemaVersion)
	}
	if r.CanSelfApprove {
		return errors.New("契约违规: can_self_approve 必须为 false")
	}
	if r.Verdict != "PASS" && r.Verdict != "BLOCK" {
		return fmt.Errorf("无效的验货结论 verdict: %s", r.Verdict)
	}
	for _, it := range r.Items {
		switch it.Status {
		case "PASS", "BLOCK", "WARN", "SKIPPED":
		default:
			return fmt.Errorf("无效的核查条目状态 %s (%s)", it.Status, it.Code)
		}
		if it.Status == "BLOCK" && r.Verdict != "BLOCK" {
			return fmt.Errorf("验货单逻辑矛盾: 条目 %s 为 BLOCK 但顶层结论为 %s", it.Code, r.Verdict)
		}
	}
	if r.TrustTier != TrustTierLocal && r.TrustTier != TrustTierCI {
		return fmt.Errorf("不支持的信任等级 trust_tier: %s", r.TrustTier)
	}
	if opt.RequireCINotary && r.TrustTier != TrustTierCI {
		return fmt.Errorf("公证等级不足: 要求 %s，实际为 %s", TrustTierCI, r.TrustTier)
	}
	if opt.ExpectedProjectName != "" && r.ProjectName != opt.ExpectedProjectName {
		return fmt.Errorf("重放拦截: project_name 不匹配 (期望 %s，实际 %s)", opt.ExpectedProjectName, r.ProjectName)
	}
	if opt.ExpectedHeadCommitSHA != "" && !strings.EqualFold(r.HeadCommitSHA, opt.ExpectedHeadCommitSHA) {
		return fmt.Errorf("重放拦截: head_commit_sha 不匹配 (期望 %s，实际 %s)", opt.ExpectedHeadCommitSHA, r.HeadCommitSHA)
	}
	if opt.ExpectedDiffSHA256 != "" && !strings.EqualFold(r.DiffSHA256, opt.ExpectedDiffSHA256) {
		return fmt.Errorf("重放拦截: diff_sha256 不匹配 (期望 %s，实际 %s)", opt.ExpectedDiffSHA256, r.DiffSHA256)
	}
	if opt.ExpectedSpecSHA256 != "" && !strings.EqualFold(r.SpecSHA256, opt.ExpectedSpecSHA256) {
		return fmt.Errorf("重放拦截: spec_sha256 不匹配 (期望 %s，实际 %s)", opt.ExpectedSpecSHA256, r.SpecSHA256)
	}
	pubHex := strings.TrimSpace(r.PublicKeyHex)
	if (opt.RequirePinnedPub || opt.PinnedPublicKeyHex != "") && strings.TrimSpace(opt.PinnedPublicKeyHex) == "" {
		return errors.New("指定公钥固定校验但公钥内容为空")
	}
	if opt.PinnedPublicKeyHex != "" && !strings.EqualFold(strings.TrimSpace(opt.PinnedPublicKeyHex), pubHex) {
		return errors.New("公钥指纹与指定可信公钥不一致，疑似替换密钥伪造")
	}
	if lowOrderEd25519PubKeys[strings.ToLower(pubHex)] {
		return errors.New("拒绝低阶或全零退化 Ed25519 公钥")
	}
	pubBytes, err := hex.DecodeString(pubHex)
	if err != nil || len(pubBytes) != ed25519.PublicKeySize {
		return errors.New("验货单公钥格式无效")
	}
	if !isCanonicalEd25519PointEncoding(pubBytes) {
		return errors.New("拒绝非规范编码 Ed25519 公钥")
	}
	sigBytes, err := hex.DecodeString(strings.TrimSpace(r.SignatureHex))
	if err != nil || len(sigBytes) != ed25519.SignatureSize {
		return errors.New("验货单 Ed25519 签名格式无效")
	}
	expectedDigest, sum := canonicalPayloadHash(*r)
	if !strings.EqualFold(r.PayloadSHA256, expectedDigest) {
		return errors.New("验货单内容摘要不匹配，文件已被篡改")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubBytes), sum[:], sigBytes) {
		return errors.New("Ed25519 数字签名校验未通过")
	}
	return nil
}

func isCanonicalEd25519PointEncoding(pub []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	var be [32]byte
	for i := 0; i < 32; i++ {
		be[i] = pub[31-i]
	}
	be[0] &= 0x7f
	y := new(big.Int).SetBytes(be[:])
	// Curve25519 prime p = 2^255 - 19
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	return y.Cmp(p) < 0
}

func escapeMarkdownInline(s string) string {
	r := strings.NewReplacer(
		"\r", " ",
		"\n", " ",
		"\\", "\\\\",
		"`", "\\`",
		"*", "\\*",
		"_", "\\_",
		"[", "\\[",
		"]", "\\]",
		"<", "&lt;",
		">", "&gt;",
		"|", "\\|",
		"@", "&#64;",
		"://", ":&#47;&#47;",
	)
	return r.Replace(s)
}

func escapeMarkdownCode(s string) string {
	r := strings.NewReplacer(
		"\r", " ",
		"\n", " ",
		"`", "'",
		"<", "&lt;",
		">", "&gt;",
		"|", "\\|",
		"@", "&#64;",
	)
	return r.Replace(s)
}

func RenderPRCommentMD(r *Receipt) string {
	statusEmoji := "✅ PASS"
	if r.Verdict != "PASS" {
		statusEmoji = "🚫 BLOCK"
	}
	trustLabel := "⚠️ **本地自查单 · 未经独立后台公证** (`LOCAL_SELF_CHECK`)"
	if r.TrustTier == TrustTierCI {
		trustLabel = fmt.Sprintf("🛡️ **独立隔离流水线公证** (`ISOLATED_CI_NOTARY` · `%s`)", escapeMarkdownCode(r.NotaryProvider))
	}
	specFilesEscaped := make([]string, 0, len(r.SpecFiles))
	for _, sf := range r.SpecFiles {
		specFilesEscaped = append(specFilesEscaped, escapeMarkdownInline(sf))
	}
	var b strings.Builder
	b.WriteString("## 红岩 RedCrag · AI 代码验货单\n\n")
	fmt.Fprintf(&b, "- **核验结论**：`%s`\n", statusEmoji)
	fmt.Fprintf(&b, "- **公证等级**：%s\n", trustLabel)
	fmt.Fprintf(&b, "- **项目 / 提交**：`%s` @ `%s`\n", escapeMarkdownCode(r.ProjectName), escapeMarkdownCode(shortHex(r.HeadCommitSHA, 12)))
	fmt.Fprintf(&b, "- **变更指纹 (`diff_sha256`)**：`%s`\n", escapeMarkdownCode(shortHex(r.DiffSHA256, 16)))
	fmt.Fprintf(&b, "- **需求规格指纹 (`spec_sha256`)**：`%s` (%s)\n", escapeMarkdownCode(shortHex(r.SpecSHA256, 16)), nonEmpty(strings.Join(specFilesEscaped, ", "), "未检测到规格文档"))
	fmt.Fprintf(&b, "- **真实测试复跑**：退出码 `%d` · 输出指纹 `%s`\n", r.TestExitCode, escapeMarkdownCode(nonEmpty(shortHex(r.TestOutputSHA256, 16), "未执行")))
	fmt.Fprintf(&b, "- **施工 → 验货模型**：`%s` → `%s`（`can_self_approve: false`）\n\n", escapeMarkdownCode(nonEmpty(r.BuilderFamily, "未声明")), escapeMarkdownCode(nonEmpty(r.ReviewerFamily, "仅本地硬锁")))

	b.WriteString("| 核查项 | 状态 | 详细说明 |\n| :--- | :--- | :--- |\n")
	for _, it := range r.Items {
		st := escapeMarkdownInline(it.Status)
		switch it.Status {
		case "PASS":
			st = "✅ PASS"
		case "BLOCK":
			st = "🚫 BLOCK"
		case "WARN":
			st = "⚠️ WARN"
		case "SKIPPED":
			st = "⏭️ SKIPPED"
		}
		fmt.Fprintf(&b, "| %s (`%s`) | %s | %s |\n", escapeMarkdownInline(it.Title), escapeMarkdownCode(it.Code), st, escapeMarkdownInline(it.Summary))
	}
	b.WriteString("\n---\n")
	fmt.Fprintf(&b, "- **内容摘要 (`payload_sha256`)**：`%s`\n", escapeMarkdownCode(r.PayloadSHA256))
	fmt.Fprintf(&b, "- **Ed25519 公钥**：`%s`\n", escapeMarkdownCode(shortHex(r.PublicKeyHex, 24)))
	b.WriteString("- **离线验真**：`rc verify receipt.json --pub ed25519.pub` 或浏览器直接打开 `receipt.html`\n")
	return b.String()
}

func RenderReceiptHTML(r *Receipt) string {
	rawJSONBytes, _ := json.MarshalIndent(r, "", "  ")
	// Escape '<' inside embedded JSON script tag so HTML parser cannot prematurely close </script>.
	// JSON.parse decodes \u003c back to '<' transparently before canonical hash verification.
	safeEmbeddedJSON := strings.ReplaceAll(string(rawJSONBytes), "<", `\u003c`)

	escapedTitle := html.EscapeString(nonEmpty(r.ProjectName, "未命名项目"))
	const htmlTemplate = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>红岩 RedCrag · AI 代码验货单 (__RC_TITLE__)</title>
<style>
  :root {
    --rc-deep: #7A0D0D;
    --rc-primary: #B91C1C;
    --rc-bright: #E53935;
    --rc-soft: #FCA5A5;
    --rc-tint: #FDE8E8;
    --ink: #1C1917;
    --muted: #57534E;
    --bg: #FAF7F6;
    --card: #FFFFFF;
    --ok-bg: #ECFDF3;
    --ok-fg: #146C43;
    --err-bg: #FEF2F2;
    --err-fg: #B91C1C;
    --warn-bg: #FFFBEB;
    --warn-fg: #92400E;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px 18px 48px;
    background: var(--bg);
    color: var(--ink);
    font-family: -apple-system, BlinkMacSystemFont, "PingFang SC", "Noto Sans SC", sans-serif;
  }
  .wrap {
    max-width: 860px;
    margin: 0 auto;
    background: var(--card);
    border: 1px solid rgba(122, 13, 13, 0.14);
    border-radius: 16px;
    padding: 28px 30px;
    box-shadow: 0 12px 32px rgba(122, 13, 13, 0.06);
  }
  .header {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
    border-bottom: 1px solid rgba(0, 0, 0, 0.08);
    padding-bottom: 18px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 16px;
    flex-wrap: wrap;
  }
  .brand-lockup {
    height: 48px;
    width: auto;
    display: block;
    flex-shrink: 0;
  }
  .brand-divider {
    width: 1px;
    height: 36px;
    background: rgba(122, 13, 13, 0.16);
  }
  .brand-kicker {
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.12em;
    color: var(--rc-primary);
    text-transform: uppercase;
  }
  .brand-title {
    margin: 3px 0 0;
    font-size: 22px;
    font-weight: 700;
    color: var(--ink);
  }
  .verdict-pill {
    padding: 8px 18px;
    border-radius: 999px;
    font-size: 15px;
    font-weight: 700;
    background: #F5F5F4;
    color: var(--muted);
  }
  .verdict-pill.pass { background: var(--ok-bg); color: var(--ok-fg); }
  .verdict-pill.block { background: var(--err-bg); color: var(--err-fg); }
  .verify-banner {
    margin-top: 18px;
    padding: 13px 16px;
    border-radius: 12px;
    font-size: 14px;
    font-weight: 600;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
    border: 1px solid rgba(0, 0, 0, 0.1);
    background: #F5F5F4;
  }
  .verify-banner.ok {
    background: var(--ok-bg);
    color: var(--ok-fg);
    border-color: rgba(20, 108, 67, 0.28);
  }
  .verify-banner.unpinned {
    background: var(--warn-bg);
    color: var(--warn-fg);
    border-color: rgba(146, 64, 14, 0.30);
  }
  .verify-banner.fail {
    background: var(--err-bg);
    color: var(--err-fg);
    border-color: rgba(185, 28, 28, 0.35);
  }
  .pin-box {
    margin-top: 10px;
    padding: 10px 14px;
    border-radius: 10px;
    background: #FAF9F8;
    border: 1px solid rgba(0, 0, 0, 0.08);
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    font-size: 12px;
    color: var(--muted);
  }
  .pin-input {
    flex: 1 1 280px;
    padding: 6px 10px;
    border-radius: 7px;
    border: 1px solid rgba(0, 0, 0, 0.16);
    background: #FFFFFF;
    color: var(--ink);
    font-size: 12px;
  }
  .pin-btn {
    padding: 6px 12px;
    border-radius: 7px;
    border: 1px solid var(--rc-deep);
    background: var(--rc-deep);
    color: #FFFFFF;
    font-size: 12px;
    font-weight: 600;
    cursor: pointer;
  }
  .pin-status {
    font-weight: 600;
    font-size: 12px;
  }
  .verify-engine {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 11px;
    font-weight: 500;
    opacity: 0.85;
  }
  .trust-banner {
    margin-top: 12px;
    padding: 11px 16px;
    border-radius: 10px;
    font-size: 13px;
    font-weight: 600;
  }
  .trust-banner.local {
    background: var(--warn-bg);
    color: var(--warn-fg);
    border: 1px solid rgba(146, 64, 14, 0.25);
  }
  .trust-banner.ci {
    background: var(--rc-tint);
    color: var(--rc-deep);
    border: 1px solid var(--rc-soft);
  }
  .meta-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
    gap: 10px 16px;
    margin: 20px 0;
    padding: 16px;
    background: #FAF9F8;
    border-radius: 12px;
    border: 1px solid rgba(0, 0, 0, 0.06);
    font-size: 13px;
    color: var(--muted);
  }
  .meta-item strong { color: var(--ink); }
  .mono {
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    word-break: break-all;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 14px;
    margin-top: 8px;
  }
  th {
    background: #F5F5F4;
    text-align: left;
    color: var(--muted);
    font-size: 12px;
    padding: 10px 12px;
  }
  td {
    padding: 12px;
    border-bottom: 1px solid rgba(0, 0, 0, 0.06);
    vertical-align: top;
  }
  .st-pass { color: var(--ok-fg); font-weight: 700; }
  .st-block { color: var(--err-fg); font-weight: 700; }
  .st-warn { color: var(--warn-fg); font-weight: 700; }
  .st-skip { color: #6C757D; font-weight: 600; }
  .files-box {
    margin-top: 18px;
    font-size: 12px;
    color: var(--muted);
  }
  .crypto-footer {
    margin-top: 22px;
    padding: 14px 16px;
    background: #171516;
    color: #E7E5E4;
    border-radius: 10px;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px;
    line-height: 1.75;
    word-break: break-all;
  }
  .muted-hidden { opacity: 0.35; filter: blur(1px); }
</style>
</head>
<body>
<div class="wrap">
  <div class="header">
    <div class="brand">
      <img class="brand-lockup" src="data:image/webp;base64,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" alt="红岩 RedCrag">
      <div class="brand-divider"></div>
      <div>
        <div class="brand-kicker">AI 代码隐形监理与防伪验货</div>
        <h1 class="brand-title">红岩 RedCrag · AI 代码验货单</h1>
      </div>
    </div>
    <div id="rc-verdict-pill" class="verdict-pill">验签初始化中...</div>
  </div>

  <div id="rc-verify-banner" class="verify-banner">
    <span id="rc-verify-text">正在执行浏览器离线密码学验签...</span>
    <span id="rc-verify-engine" class="verify-engine"></span>
  </div>
  <noscript>
    <div class="verify-banner fail">✗ 警告：当前浏览器禁用了 JavaScript，无法完成离线密码学验签，请启用脚本或运行 rc verify 命令行验真。</div>
  </noscript>

  <div id="rc-pin-box" class="pin-box">
    <label for="rc-pin-input">团队公钥指纹钉扎核对（防自签伪造）：</label>
    <input id="rc-pin-input" class="pin-input mono" type="text" placeholder="粘贴 64 位团队 CI 公钥 hex（或通过 ?pub=<hex> 自动核对）" autocomplete="off" spellcheck="false">
    <button id="rc-pin-btn" class="pin-btn" type="button">钉扎核对</button>
    <span id="rc-pin-status" class="pin-status"></span>
  </div>

  <div id="rc-trust-banner" class="trust-banner local">正在核对信任等级...</div>

  <div id="rc-protected-body">
    <div id="rc-meta-grid" class="meta-grid"></div>
    <table>
      <thead>
        <tr>
          <th style="width:24%;">核查项</th>
          <th style="width:12%;">状态</th>
          <th>详细说明</th>
        </tr>
      </thead>
      <tbody id="rc-items-body">
        <tr><td colspan="3" style="color:#78716C;">等待本地密码学验签完成后动态渲染核查明细...</td></tr>
      </tbody>
    </table>
    <div id="rc-files-box" class="files-box"></div>
    <div id="rc-crypto-footer" class="crypto-footer"></div>
  </div>
</div>

<script id="redcrag-receipt-data" type="application/json">__RC_JSON__</script>
<script>
(function () {
  "use strict";

  const MASK64 = 0xffffffffffffffffn;
  const P = (1n << 255n) - 19n;
  const L = (1n << 252n) + 27742317777372353535851937790883648493n;

  function mod(a, m) {
    const r = a % m;
    return r >= 0n ? r : r + m;
  }

  function modPow(base, exp, m) {
    let res = 1n;
    let b = mod(base, m);
    let e = exp;
    while (e > 0n) {
      if (e & 1n) res = (res * b) % m;
      b = (b * b) % m;
      e >>= 1n;
    }
    return res;
  }

  function modInv(a, m) {
    return modPow(a, m - 2n, m);
  }

  const D_CURVE = mod(-121665n * modInv(121666n, P), P);
  const I_SQRT = modPow(2n, (P - 1n) >> 2n, P);

  function recoverX(y, sign) {
    if (y >= P) return null;
    const y2 = (y * y) % P;
    const u = mod(y2 - 1n, P);
    const v = mod(D_CURVE * y2 + 1n, P);
    const v3 = mod(v * v * v, P);
    const v7 = mod(v3 * v3 * v, P);
    const uv7 = mod(u * v7, P);
    let x = mod(u * v3 * modPow(uv7, (P - 5n) >> 3n, P), P);
    const vx2 = mod(v * x * x, P);
    if (vx2 !== u) {
      if (vx2 === mod(-u, P)) {
        x = mod(x * I_SQRT, P);
      } else {
        return null;
      }
    }
    if (x === 0n && sign === 1) return null;
    if (Number(x & 1n) !== sign) x = P - x;
    return x;
  }

  const BY = mod(4n * modInv(5n, P), P);
  const BX = recoverX(BY, 0);
  const BASE_PT = [BX, BY, 1n, mod(BX * BY, P)];

  function decodePoint(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return null;
    let y = 0n;
    for (let i = 0; i < 31; i++) {
      y |= BigInt(bytes[i]) << BigInt(i * 8);
    }
    y |= BigInt(bytes[31] & 0x7f) << 248n;
    const sign = (bytes[31] >> 7) & 1;
    const x = recoverX(y, sign);
    if (x === null) return null;
    return [x, y, 1n, mod(x * y, P)];
  }

  function pointAdd(p1, p2) {
    const X1 = p1[0], Y1 = p1[1], Z1 = p1[2], T1 = p1[3];
    const X2 = p2[0], Y2 = p2[1], Z2 = p2[2], T2 = p2[3];
    const A = mod((Y1 - X1) * (Y2 - X2), P);
    const B = mod((Y1 + X1) * (Y2 + X2), P);
    const C = mod(2n * D_CURVE * T1 * T2, P);
    const D_ = mod(2n * Z1 * Z2, P);
    const E = mod(B - A, P);
    const F = mod(D_ - C, P);
    const G = mod(D_ + C, P);
    const H = mod(B + A, P);
    return [mod(E * F, P), mod(G * H, P), mod(F * G, P), mod(E * H, P)];
  }

  function pointEqual(p1, p2) {
    return mod(p1[0] * p2[2], P) === mod(p2[0] * p1[2], P) &&
           mod(p1[1] * p2[2], P) === mod(p2[1] * p1[2], P);
  }

  function scalarMult(pt, k) {
    let acc = [0n, 1n, 1n, 0n];
    let cur = pt;
    let s = k;
    while (s > 0n) {
      if (s & 1n) acc = pointAdd(acc, cur);
      cur = pointAdd(cur, cur);
      s >>= 1n;
    }
    return acc;
  }

  function bytesToBigIntLE(bytes) {
    let v = 0n;
    for (let i = 0; i < bytes.length; i++) {
      v |= BigInt(bytes[i]) << BigInt(i * 8);
    }
    return v;
  }

  function hexToBytes(hexStr) {
    if (typeof hexStr !== "string" || hexStr.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hexStr)) {
      return null;
    }
    const out = new Uint8Array(hexStr.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = parseInt(hexStr.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  function bytesToHex(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i++) {
      s += bytes[i].toString(16).padStart(2, "0");
    }
    return s;
  }

  function utf8Encode(str) {
    if (typeof TextEncoder !== "undefined") {
      return new TextEncoder().encode(str);
    }
    const bin = unescape(encodeURIComponent(str));
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function sha256Bytes(msg) {
    const K = new Uint32Array([
      0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
      0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
      0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
      0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
      0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
      0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
      0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
      0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
    ]);
    const H = new Uint32Array([
      0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    ]);
    const rotr = (x, n) => (x >>> n) | (x << (32 - n));
    const paddedLen = Math.ceil((msg.length + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(msg);
    buf[msg.length] = 0x80;
    const bitLen = msg.length * 8;
    const dv = new DataView(buf.buffer);
    dv.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    dv.setUint32(paddedLen - 4, bitLen >>> 0, false);
    const W = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
      for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
      for (let i = 16; i < 64; i++) {
        const s0 = rotr(W[i-15], 7) ^ rotr(W[i-15], 18) ^ (W[i-15] >>> 3);
        const s1 = rotr(W[i-2], 17) ^ rotr(W[i-2], 19) ^ (W[i-2] >>> 10);
        W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
      }
      let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (let i = 0; i < 64; i++) {
        const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const ch = (e & f) ^ ((~e) & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
        const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0; H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0; H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    const out = new Uint8Array(32);
    const outDv = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outDv.setUint32(i * 4, H[i], false);
    return out;
  }

  function sha512Bytes(msg) {
    const K = [
      0x428a2f98d728ae22n,0x7137449123ef65cdn,0xb5c0fbcfec4d3b2fn,0xe9b5dba58189dbbcn,
      0x3956c25bf348b538n,0x59f111f1b605d019n,0x923f82a4af194f9bn,0xab1c5ed5da6d8118n,
      0xd807aa98a3030242n,0x12835b0145706fben,0x243185be4ee4b28cn,0x550c7dc3d5ffb4e2n,
      0x72be5d74f27b896fn,0x80deb1fe3b1696b1n,0x9bdc06a725c71235n,0xc19bf174cf692694n,
      0xe49b69c19ef14ad2n,0xefbe4786384f25e3n,0x0fc19dc68b8cd5b5n,0x240ca1cc77ac9c65n,
      0x2de92c6f592b0275n,0x4a7484aa6ea6e483n,0x5cb0a9dcbd41fbd4n,0x76f988da831153b5n,
      0x983e5152ee66dfabn,0xa831c66d2db43210n,0xb00327c898fb213fn,0xbf597fc7beef0ee4n,
      0xc6e00bf33da88fc2n,0xd5a79147930aa725n,0x06ca6351e003826fn,0x142929670a0e6e70n,
      0x27b70a8546d22ffcn,0x2e1b21385c26c926n,0x4d2c6dfc5ac42aedn,0x53380d139d95b3dfn,
      0x650a73548baf63den,0x766a0abb3c77b2a8n,0x81c2c92e47edaee6n,0x92722c851482353bn,
      0xa2bfe8a14cf10364n,0xa81a664bbc423001n,0xc24b8b70d0f89791n,0xc76c51a30654be30n,
      0xd192e819d6ef5218n,0xd69906245565a910n,0xf40e35855771202an,0x106aa07032bbd1b8n,
      0x19a4c116b8d2d0c8n,0x1e376c085141ab53n,0x2748774cdf8eeb99n,0x34b0bcb5e19b48a8n,
      0x391c0cb3c5c95a63n,0x4ed8aa4ae3418acbn,0x5b9cca4f7763e373n,0x682e6ff3d6b2b8a3n,
      0x748f82ee5defb2fcn,0x78a5636f43172f60n,0x84c87814a1f0ab72n,0x8cc702081a6439ecn,
      0x90befffa23631e28n,0xa4506cebde82bde9n,0xbef9a3f7b2c67915n,0xc67178f2e372532bn,
      0xca273eceea26619cn,0xd186b8c721c0c207n,0xeada7dd6cde0eb1en,0xf57d4f7fee6ed178n,
      0x06f067aa72176fban,0x0a637dc5a2c898a6n,0x113f9804bef90daen,0x1b710b35131c471bn,
      0x28db77f523047d84n,0x32caab7b40c72493n,0x3c9ebe0a15c9bebcn,0x431d67c49c100d4cn,
      0x4cc5d4becb3e42b6n,0x597f299cfc657e2an,0x5fcb6fab3ad6faecn,0x6c44198c4a475817n
    ];
    const H = [
      0x6a09e667f3bcc908n,0xbb67ae8584caa73bn,0x3c6ef372fe94f82bn,0xa54ff53a5f1d36f1n,
      0x510e527fade682d1n,0x9b05688c2b3e6c1fn,0x1f83d9abfb41bd6bn,0x5be0cd19137e2179n
    ];
    const rotr = (x, n) => ((x >> n) | (x << (64n - n))) & MASK64;
    const paddedLen = Math.ceil((msg.length + 17) / 128) * 128;
    const buf = new Uint8Array(paddedLen);
    buf.set(msg);
    buf[msg.length] = 0x80;
    let bitLen = BigInt(msg.length) * 8n;
    for (let i = 0; i < 16; i++) {
      buf[paddedLen - 1 - i] = Number((bitLen >> BigInt(i * 8)) & 0xffn);
    }
    const W = new Array(80);
    for (let off = 0; off < paddedLen; off += 128) {
      for (let i = 0; i < 16; i++) {
        let v = 0n;
        for (let j = 0; j < 8; j++) v = (v << 8n) | BigInt(buf[off + i * 8 + j]);
        W[i] = v;
      }
      for (let i = 16; i < 80; i++) {
        const s0 = rotr(W[i-15], 1n) ^ rotr(W[i-15], 8n) ^ (W[i-15] >> 7n);
        const s1 = rotr(W[i-2], 19n) ^ rotr(W[i-2], 61n) ^ (W[i-2] >> 6n);
        W[i] = (W[i-16] + s0 + W[i-7] + s1) & MASK64;
      }
      let [a, b, c, d, e, f, g, h] = H;
      for (let i = 0; i < 80; i++) {
        const S1 = rotr(e, 14n) ^ rotr(e, 18n) ^ rotr(e, 41n);
        const ch = (e & f) ^ ((~e & MASK64) & g);
        const t1 = (h + S1 + ch + K[i] + W[i]) & MASK64;
        const S0 = rotr(a, 28n) ^ rotr(a, 34n) ^ rotr(a, 39n);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) & MASK64;
        h = g; g = f; f = e; e = (d + t1) & MASK64; d = c; c = b; b = a; a = (t1 + t2) & MASK64;
      }
      H[0] = (H[0] + a) & MASK64; H[1] = (H[1] + b) & MASK64; H[2] = (H[2] + c) & MASK64; H[3] = (H[3] + d) & MASK64;
      H[4] = (H[4] + e) & MASK64; H[5] = (H[5] + f) & MASK64; H[6] = (H[6] + g) & MASK64; H[7] = (H[7] + h) & MASK64;
    }
    const out = new Uint8Array(64);
    for (let i = 0; i < 8; i++) {
      for (let j = 0; j < 8; j++) {
        out[i * 8 + (7 - j)] = Number((H[i] >> BigInt(j * 8)) & 0xffn);
      }
    }
    return out;
  }

  function ed25519VerifyPure(sig64, msgBytes, pub32) {
    if (!(sig64 instanceof Uint8Array) || sig64.length !== 64) return false;
    if (!(pub32 instanceof Uint8Array) || pub32.length !== 32) return false;
    const A = decodePoint(pub32);
    if (!A) return false;
    const RBytes = sig64.slice(0, 32);
    const R = decodePoint(RBytes);
    if (!R) return false;
    const S = bytesToBigIntLE(sig64.slice(32, 64));
    if (S >= L) return false;
    const hIn = new Uint8Array(64 + msgBytes.length);
    hIn.set(RBytes, 0);
    hIn.set(pub32, 32);
    hIn.set(msgBytes, 64);
    const k = bytesToBigIntLE(sha512Bytes(hIn)) % L;
    const lhs = scalarMult(BASE_PT, S);
    const rhs = pointAdd(R, scalarMult(A, k));
    return pointEqual(lhs, rhs);
  }

  const REQUIRED_KEYS = [
    "schema_version","project_name","head_commit_sha","diff_sha256","spec_sha256","spec_files",
    "checked_at","verdict","trust_tier","notary_provider","builder_family","reviewer_family",
    "can_self_approve","test_command","test_exit_code","test_output_sha256","changed_files",
    "items","public_key_hex","payload_sha256","signature_hex"
  ];

  const LOW_ORDER_PUBS = new Set([
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"
  ]);

  function canonicalPayloadJSON(obj) {
    if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
      throw new Error("无效的验货单 JSON 对象");
    }
    for (const k of REQUIRED_KEYS) {
      if (!Object.prototype.hasOwnProperty.call(obj, k)) {
        throw new Error("验货单缺少必要字段: " + k);
      }
    }
    if (obj.schema_version !== "redcrag-receipt/1.0") {
      throw new Error("不支持的验货单版本");
    }
    if (obj.can_self_approve !== false) {
      throw new Error("契约违规: can_self_approve 必须为 false");
    }
    if (obj.verdict !== "PASS" && obj.verdict !== "BLOCK") {
      throw new Error("无效的验货单 verdict");
    }
    if (!Number.isSafeInteger(obj.test_exit_code)) {
      throw new Error("test_exit_code 字段类型无效");
    }
    if (!Array.isArray(obj.spec_files) || !Array.isArray(obj.changed_files) || !Array.isArray(obj.items)) {
      throw new Error("数组字段格式无效");
    }
    const items = obj.items.map(function (it) {
      if (!it || typeof it !== "object" || typeof it.code !== "string" || typeof it.title !== "string" ||
          typeof it.status !== "string" || typeof it.summary !== "string") {
        throw new Error("核查条目格式无效");
      }
      if (!["PASS", "BLOCK", "WARN", "SKIPPED"].includes(it.status)) {
        throw new Error("核查条目包含未识别状态: " + it.status);
      }
      if (it.status === "BLOCK" && obj.verdict !== "BLOCK") {
        throw new Error("验货单逻辑矛盾: 含 BLOCK 项但结论非 BLOCK");
      }
      return { code: it.code, title: it.title, status: it.status, summary: it.summary };
    });
    const strFields = [
      "project_name","head_commit_sha","diff_sha256","spec_sha256","checked_at",
      "verdict","trust_tier","notary_provider","builder_family","reviewer_family",
      "test_command","test_output_sha256","public_key_hex","payload_sha256","signature_hex"
    ];
    for (const sf of strFields) {
      if (typeof obj[sf] !== "string") {
        throw new Error("字符串字段类型无效: " + sf);
      }
    }
    const canonical = {
      schema_version: obj.schema_version,
      project_name: obj.project_name,
      head_commit_sha: obj.head_commit_sha,
      diff_sha256: obj.diff_sha256,
      spec_sha256: obj.spec_sha256,
      spec_files: obj.spec_files.map(function (x) { if (typeof x !== "string") throw new Error("spec_files 含非法元素"); return x; }),
      checked_at: obj.checked_at,
      verdict: obj.verdict,
      trust_tier: obj.trust_tier,
      notary_provider: obj.notary_provider,
      builder_family: obj.builder_family,
      reviewer_family: obj.reviewer_family,
      can_self_approve: false,
      test_command: obj.test_command,
      test_exit_code: obj.test_exit_code,
      test_output_sha256: obj.test_output_sha256,
      changed_files: obj.changed_files.map(function (x) { if (typeof x !== "string") throw new Error("changed_files 含非法元素"); return x; }),
      items: items,
      public_key_hex: obj.public_key_hex
    };
    return JSON.stringify(canonical);
  }

  async function verifyReceiptEnvelope(rawJsonText, opts) {
    opts = opts || {};
    const parsed = JSON.parse(rawJsonText);
    const canonicalStr = canonicalPayloadJSON(parsed);
    if (LOW_ORDER_PUBS.has(parsed.public_key_hex.toLowerCase())) {
      return { valid: false, reason: "拒绝低阶或全零退化 Ed25519 公钥", data: parsed, engine: "KeyCheck" };
    }
    const canonicalBytes = utf8Encode(canonicalStr);
    const digestBytes = sha256Bytes(canonicalBytes);
    const recomputedHex = bytesToHex(digestBytes);
    if (recomputedHex.toLowerCase() !== parsed.payload_sha256.toLowerCase()) {
      return { valid: false, reason: "内容 SHA-256 摘要不匹配", data: parsed, engine: "SHA-256" };
    }
    const pubBytes = hexToBytes(parsed.public_key_hex);
    const sigBytes = hexToBytes(parsed.signature_hex);
    if (!pubBytes || pubBytes.length !== 32 || !sigBytes || sigBytes.length !== 64) {
      return { valid: false, reason: "Ed25519 公钥或签名长度无效", data: parsed, engine: "FormatCheck" };
    }
    let sigOk = false;
    let engine = "Pure JS BigInt RFC 8032 Ed25519";
    if (!opts.forcePureJS && typeof crypto !== "undefined" && crypto.subtle && typeof crypto.subtle.verify === "function") {
      try {
        const key = await crypto.subtle.importKey("raw", pubBytes, { name: "Ed25519" }, false, ["verify"]);
        sigOk = await crypto.subtle.verify("Ed25519", key, sigBytes, digestBytes);
        engine = "WebCrypto Ed25519";
      } catch (_err) {
        sigOk = ed25519VerifyPure(sigBytes, digestBytes, pubBytes);
        engine = "Pure JS BigInt RFC 8032 Ed25519";
      }
    } else {
      sigOk = ed25519VerifyPure(sigBytes, digestBytes, pubBytes);
    }
    if (!sigOk) {
      return { valid: false, reason: "Ed25519 非对称签名校验未通过", data: parsed, engine: engine };
    }
    if (opts.pinnedPublicKeyHex !== undefined && opts.pinnedPublicKeyHex !== null && String(opts.pinnedPublicKeyHex).trim() !== "") {
      const want = String(opts.pinnedPublicKeyHex).trim().toLowerCase();
      if (want !== parsed.public_key_hex.toLowerCase()) {
        return { valid: false, pinMismatch: true, reason: "签发公钥与钉扎的团队可信公钥不一致（疑似自签伪造单据）", data: parsed, engine: "KeyPinning" };
      }
      return { valid: true, pinned: true, data: parsed, engine: engine, recomputedSha256: recomputedHex };
    }
    return { valid: true, pinned: false, data: parsed, engine: engine, recomputedSha256: recomputedHex };
  }

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function renderVerifiedUI(result) {
    const banner = document.getElementById("rc-verify-banner");
    const bannerText = document.getElementById("rc-verify-text");
    const bannerEng = document.getElementById("rc-verify-engine");
    const pinStatus = document.getElementById("rc-pin-status");
    const pill = document.getElementById("rc-verdict-pill");
    const trustBanner = document.getElementById("rc-trust-banner");
    const protectedBody = document.getElementById("rc-protected-body");
    const metaGrid = document.getElementById("rc-meta-grid");
    const tbody = document.getElementById("rc-items-body");
    const filesBox = document.getElementById("rc-files-box");
    const footer = document.getElementById("rc-crypto-footer");

    if (!banner || !pill || !tbody) return;
    if (!result.valid) {
      banner.className = "verify-banner fail";
      bannerText.textContent = result.pinMismatch
        ? "✗ 警告：签发公钥与团队可信公钥不一致，疑似自签伪造单据！"
        : "✗ 警告：验货单内容或签名已被篡改，验签失效";
      bannerEng.textContent = result.reason ? ("原因: " + result.reason + " · " + (result.engine || "")) : "";
      if (pinStatus) {
        pinStatus.textContent = result.pinMismatch ? "✗ 公钥不匹配" : "";
        pinStatus.className = "pin-status st-block";
      }
      pill.className = "verdict-pill block";
      pill.textContent = result.pinMismatch ? "公钥不匹配 · 不可信" : "签名失效 · 不可信";
      trustBanner.className = "trust-banner local";
      trustBanner.textContent = result.pinMismatch
        ? "✗ 签发公钥与所提供的团队公钥不一致，以下内容已停止采信"
        : "✗ 密码学验签失败，以下内容已停止采信";
      protectedBody.classList.add("muted-hidden");
      tbody.textContent = "";
      const tr = el("tr");
      const td = el("td", "st-block", "验签或公钥钉扎未通过，已阻止渲染未受信任的明细表。请核对原始 receipt.json 或重新由独立流水线签发。");
      td.colSpan = 3;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    const r = result.data;
    if (protectedBody && protectedBody.classList && typeof protectedBody.classList.remove === "function") {
      protectedBody.classList.remove("muted-hidden");
    }
    if (result.pinned) {
      banner.className = "verify-banner ok";
      bannerText.textContent = "🛡️ 浏览器离线验签通过 · 已完成团队可信公钥钉扎核对";
      if (pinStatus) {
        pinStatus.textContent = "✓ 团队公钥匹配";
        pinStatus.className = "pin-status st-pass";
      }
    } else {
      banner.className = "verify-banner unpinned";
      bannerText.textContent = "✓ 单据内部签名完整（未核对团队公钥，请粘贴团队 CI 公钥钉扎防伪）";
      if (pinStatus) {
        pinStatus.textContent = "⚠️ 尚未钉扎团队公钥";
        pinStatus.className = "pin-status st-warn";
      }
    }
    bannerEng.textContent = "验签引擎: " + result.engine;

    if (r.verdict === "PASS") {
      pill.className = "verdict-pill pass";
      pill.textContent = "验货通过 · PASS";
    } else {
      pill.className = "verdict-pill block";
      pill.textContent = "拦截未通过 · BLOCK";
    }

    if (r.trust_tier === "ISOLATED_CI_NOTARY") {
      trustBanner.className = "trust-banner ci";
      trustBanner.textContent = "🛡️ 独立隔离流水线公证 · ISOLATED_CI_NOTARY (" + (r.notary_provider || "ci") + ")";
    } else {
      trustBanner.className = "trust-banner local";
      trustBanner.textContent = "⚠️ 本地自查单 · 未经独立后台公证（仅作开发者自检，正式交付验收建议由独立隔离 CI 流水线签发）";
    }

    metaGrid.textContent = "";
    const metas = [
      ["项目名称", r.project_name || "-"],
      ["核验时间 (UTC)", r.checked_at || "-"],
      ["提交指纹 (HEAD)", r.head_commit_sha || "-"],
      ["变更指纹 (diff_sha256)", r.diff_sha256 || "-"],
      ["规格指纹 (spec_sha256)", (r.spec_sha256 || "-") + (r.spec_files && r.spec_files.length ? " (" + r.spec_files.join(", ") + ")" : "")],
      ["施工 → 验货模型", (r.builder_family || "未声明") + " → " + (r.reviewer_family || "仅本地硬锁") + " (can_self_approve=false)"],
      ["真实测试复跑", "退出码 " + String(r.test_exit_code) + (r.test_output_sha256 ? " · 输出 " + r.test_output_sha256.slice(0, 16) + "..." : " · 未执行测试命令")]
    ];
    for (const pair of metas) {
      const div = el("div", "meta-item");
      const lbl = el("span", "", pair[0] + "：");
      const val = el("strong", "mono", pair[1]);
      div.appendChild(lbl);
      div.appendChild(val);
      metaGrid.appendChild(div);
    }

    tbody.textContent = "";
    for (const it of r.items) {
      const tr = el("tr");
      const tdTitle = el("td");
      tdTitle.appendChild(el("div", "", it.title));
      tdTitle.appendChild(el("div", "mono", it.code));
      let stCls = "st-block", stTxt = "异常 (" + it.status + ")";
      if (it.status === "PASS") { stCls = "st-pass"; stTxt = "通过 (PASS)"; }
      else if (it.status === "BLOCK") { stCls = "st-block"; stTxt = "拦截 (BLOCK)"; }
      else if (it.status === "WARN") { stCls = "st-warn"; stTxt = "告警 (WARN)"; }
      else if (it.status === "SKIPPED") { stCls = "st-skip"; stTxt = "未启用"; }
      const tdSt = el("td", stCls, stTxt);
      const tdSum = el("td", "", it.summary);
      tr.appendChild(tdTitle);
      tr.appendChild(tdSt);
      tr.appendChild(tdSum);
      tbody.appendChild(tr);
    }

    filesBox.textContent = "纳入核验文件 (" + String(r.changed_files.length) + "): " + (r.changed_files.length ? r.changed_files.join(", ") : "无");
    footer.textContent = "";
    footer.appendChild(el("div", "", "Ed25519 公钥指纹: " + r.public_key_hex));
    footer.appendChild(el("div", "", "规范内容 SHA-256: " + r.payload_sha256));
    footer.appendChild(el("div", "", "命令行离线验真: rc verify receipt.json --pub ed25519.pub"));
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = { verifyReceiptEnvelope: verifyReceiptEnvelope, canonicalPayloadJSON: canonicalPayloadJSON };
  }
  if (typeof document !== "undefined") {
    const runWithPin = async function (pinnedHex) {
      const dataEl = document.getElementById("redcrag-receipt-data");
      if (!dataEl) return;
      try {
        const res = await verifyReceiptEnvelope(dataEl.textContent, { pinnedPublicKeyHex: pinnedHex });
        renderVerifiedUI(res);
      } catch (err) {
        renderVerifiedUI({ valid: false, reason: err && err.message ? err.message : "JSON 解析失败", engine: "Parser" });
      }
    };
    const run = async function () {
      let queryPub = "";
      try {
        if (typeof location !== "undefined" && location && location.search && typeof URLSearchParams !== "undefined") {
          queryPub = (new URLSearchParams(location.search).get("pub") || "").trim();
        }
      } catch (_e) {}
      const pinInput = document.getElementById("rc-pin-input");
      const pinBtn = document.getElementById("rc-pin-btn");
      if (pinInput && queryPub) {
        pinInput.value = queryPub;
      }
      if (pinBtn && typeof pinBtn.addEventListener === "function") {
        pinBtn.addEventListener("click", function () {
          runWithPin(pinInput ? pinInput.value : "");
        });
      }
      if (pinInput && typeof pinInput.addEventListener === "function") {
        pinInput.addEventListener("keydown", function (ev) {
          if (ev && ev.key === "Enter") {
            runWithPin(pinInput.value);
          }
        });
      }
      await runWithPin(queryPub);
    };
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", run);
    } else {
      run();
    }
  }
})();
</script>
</body>
</html>`
	return strings.NewReplacer("__RC_TITLE__", escapedTitle, "__RC_JSON__", safeEmbeddedJSON).Replace(htmlTemplate)
}

func shortHex(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}
