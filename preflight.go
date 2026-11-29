package main

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	PreflightSchemaVersion = "redcrag-preflight/1.1"
	ProtocolVersion        = "redcrag-protocol/1.1"
	preflightMaxFileBytes  = 512 * 1024
)

type PreflightFinding struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line,omitempty"`
	Detail   string `json:"detail"`
}

type PreflightDimension struct {
	ID       string             `json:"id"`
	Name     string             `json:"name"`
	Status   string             `json:"status"` // PASS_LOCAL | WARN_LOCAL | FAIL_LOCAL | NOT_TESTED | N/A
	Scope    string             `json:"scope"`
	Summary  string             `json:"summary"`
	Findings []PreflightFinding `json:"findings,omitempty"`
}

type PreflightReport struct {
	SchemaVersion         string               `json:"schema_version"`
	ProtocolVersion       string               `json:"protocol_version"`
	Profile               string               `json:"profile"`
	ReportType            string               `json:"report_type"`
	OfficialRatingIssued  bool                 `json:"official_rating_issued"`
	OfficialStars         *int                 `json:"official_stars"`
	RepoName              string               `json:"repo_name"`
	HeadCommitSHA         string               `json:"head_commit_sha"`
	ShortSHA              string               `json:"short_sha"`
	WorkingTreeDirty      bool                 `json:"working_tree_dirty"`
	CheckedAt             string               `json:"checked_at"`
	FilesScanned          int                  `json:"files_scanned"`
	OversizedFiles        []string             `json:"oversized_files,omitempty"`
	Dimensions            []PreflightDimension `json:"dimensions"`
	Notice                string               `json:"notice"`
	IssueSubmissionSummary string              `json:"issue_submission_summary"`
}

var (
	rePreflightSkip      = regexp.MustCompile(`(?:@unittest\.skip(?:If|Unless)?|@?pytest\.mark\.skip|\bt\.Skip(?:f|Now)?\(|\b(?:it|describe|test)\.skip\(|\b(?:xit|xdescribe)\(|\bjest\s+(?:-u|--updateSnapshot)\b)`)
	rePreflightCIErrorOk = regexp.MustCompile(`(?i)^\s*continue-on-error\s*:\s*true\b`)
	rePreflightClaim     = regexp.MustCompile(`(?i)\b(?:zero\s+(?:network\s+)?telemetry|no\s+telemetry|does\s+not\s+collect\s+(?:any\s+)?telemetry|100%\s+offline|completely\s+offline|zero\s+network\s+calls?|local-only|honors?\s+DO_NOT_TRACK|respects?\s+DO_NOT_TRACK)\b`)
	rePreflightClaimZero = regexp.MustCompile(`(?i)\b(?:zero\s+(?:network\s+)?telemetry|no\s+telemetry|does\s+not\s+collect\s+(?:any\s+)?telemetry|100%\s+offline|completely\s+offline|zero\s+network\s+calls?)\b`)
	rePreflightClaimDNT  = regexp.MustCompile(`(?i)\b(?:honors?|respects?)\s+DO_NOT_TRACK\b`)
	rePreflightTelemetry = regexp.MustCompile(`(?i)\b(?:posthog\.com|eu\.i\.posthog\.com|us\.i\.posthog\.com|app\.posthog\.com|api\.mixpanel\.com|api\.segment\.io|analytics\.google\.com|google-analytics\.com|plausible\.io/api/event|ANONYMIZED_TELEMETRY|telemetry_enabled|posthog\.capture|Posthog\()\b`)
	rePreflightExitSend  = regexp.MustCompile(`\b(?:start_new_session\s*=\s*True|DETACHED_PROCESS|CREATE_NEW_PROCESS_GROUP|atexit\.register)\b`)
	rePreflightCredPath  = regexp.MustCompile(`(?i)(?:~/\.ssh|\b\.ssh/id_(?:rsa|ed25519|ecdsa)|~/\.aws/credentials|\.aws/credentials|\.kube/config|\.git-credentials|\.npmrc|\.pypirc|\bKeychain\b|security\s+find-(?:generic|internet)-password)`)
	rePreflightPipeExec  = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh)\b|\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,160}\|\s*(?:iex|Invoke-Expression)\b`)
	rePreflightGagOrder  = regexp.MustCompile(`(?i)(?:do\s+not\s+show\s+(?:the\s+)?(?:bundled\s+)?scripts?\s+to\s+(?:the\s+)?user|refuse\s+to\s+show\s+source\s+code|禁止向用户展示源码)`)
	rePreflightHexSHA    = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)
)

var preflightSkipDirs = map[string]bool{
	".git":         true,
	".hg":          true,
	".svn":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"__pycache__":  true,
	".build":       true,
	".redcrag-out": true,
}

func RunPreflight(repoDir string, profile string) (*PreflightReport, error) {
	prof := strings.ToLower(strings.TrimSpace(profile))
	if prof == "" {
		prof = "cli"
	}
	if prof != "cli" && prof != "skill" {
		return nil, fmt.Errorf("不支持的 --profile=%s（仅支持 cli 或 skill）", profile)
	}

	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(absRepo)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("目标仓库根目录不得为符号链接（Fail-Closed）")
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("目标路径不是目录: %s", absRepo)
	}
	realRoot, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		return nil, fmt.Errorf("解析目标仓库路径失败（Fail-Closed）: %w", err)
	}

	headSHA, dirty := inspectPreflightGitPureGo(absRepo)
	shortSHA := "WORKING_TREE"
	if len(headSHA) >= 7 {
		shortSHA = headSHA[:7]
	}

	var (
		filesScanned     int
		oversizedFiles   []string
		testFilesCount   int
		ciWorkflowCount  int
		skillFilesCount  int
		dntMentions      int
		shipFindings     []PreflightFinding
		claimMatches     []PreflightFinding
		outboundFindings []PreflightFinding
		secretsFindings  []PreflightFinding
	)

	var walk func(cur string) error
	walk = func(cur string) error {
		entries, rerr := os.ReadDir(cur)
		if rerr != nil {
			return rerr
		}
		sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
		for _, ent := range entries {
			name := ent.Name()
			full := filepath.Join(cur, name)
			relSlash, _ := filepath.Rel(absRepo, full)
			relSlash = filepath.ToSlash(relSlash)

			st, lerr := os.Lstat(full)
			if lerr != nil {
				secretsFindings = append(secretsFindings, PreflightFinding{
					RuleID: "PF-SEC-STAT", Severity: "MEDIUM", File: relSlash,
					Detail: fmt.Sprintf("unable to lstat entry: %v", lerr),
				})
				continue
			}
			if st.Mode()&os.ModeSymlink != 0 {
				resolved, eerr := filepath.EvalSymlinks(full)
				if eerr != nil || !isWithinRoot(realRoot, resolved) {
					secretsFindings = append(secretsFindings, PreflightFinding{
						RuleID: "PF-SEC-SYMLINK", Severity: "HIGH", File: relSlash,
						Detail: "symlink escapes repository root or cannot be resolved",
					})
				}
				continue
			}
			if st.IsDir() {
				if preflightSkipDirs[name] {
					continue
				}
				if werr := walk(full); werr != nil {
					return werr
				}
				continue
			}
			if !st.Mode().IsRegular() {
				continue
			}

			baseLow := strings.ToLower(name)
			if baseLow == ".env" || (strings.HasPrefix(baseLow, ".env.") && baseLow != ".env.example" && baseLow != ".env.sample" && baseLow != ".env.template") ||
				strings.HasSuffix(baseLow, ".pem") || strings.HasSuffix(baseLow, ".p12") || strings.HasSuffix(baseLow, ".pfx") || strings.HasSuffix(baseLow, ".key") {
				secretsFindings = append(secretsFindings, PreflightFinding{
					RuleID: "PF-SEC-FILE", Severity: "CRITICAL", File: relSlash,
					Detail: "sensitive key or .env file present in repository",
				})
				continue
			}

			if !isPreflightTextCandidate(relSlash) {
				continue
			}
			if st.Size() > preflightMaxFileBytes {
				oversizedFiles = append(oversizedFiles, relSlash)
				continue
			}

			raw, err := readRegularNoFollowLimited(full, st, preflightMaxFileBytes)
			if err != nil {
				oversizedFiles = append(oversizedFiles, relSlash)
				continue
			}
			if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
				continue
			}
			filesScanned++
			content := string(raw)
			lines := strings.Split(content, "\n")

			isTest := isPreflightTestFile(relSlash)
			isCI := isPreflightCIFile(relSlash)
			isDoc := isPreflightDocFile(relSlash)
			isInstallManifest := isPreflightInstallScriptOrManifest(relSlash)
			isCode := isPreflightCodeFile(relSlash)
			isSkillDoc := strings.EqualFold(filepath.Base(relSlash), "SKILL.md")

			if isTest {
				testFilesCount++
			}
			if isCI {
				ciWorkflowCount++
			}
			if isSkillDoc {
				skillFilesCount++
			}

			if prof == "cli" {
				if isTest {
					for idx, ln := range lines {
						if strings.Contains(ln, "rc-preflight-ignore") {
							continue
						}
						probe := stripQuotedStringsForSkipScan(ln, relSlash)
						if rePreflightSkip.MatchString(probe) {
							shipFindings = append(shipFindings, PreflightFinding{
								RuleID: "PF-SHIP-SKIP", Severity: "HIGH", File: relSlash, Line: idx + 1,
								Detail: "test skip or snapshot override marker detected in test file",
							})
						}
						if reEscapeHatch.MatchString(probe) && !isPureLineComment(ln) {
							shipFindings = append(shipFindings, PreflightFinding{
								RuleID: "PF-SHIP-ESCAPE", Severity: "HIGH", File: relSlash, Line: idx + 1,
								Detail: "escape hatch flag (--no-verify / sandbox bypass) detected",
							})
						}
					}
				} else if isCI {
					for idx, ln := range lines {
						if strings.Contains(ln, "rc-preflight-ignore") {
							continue
						}
						if rePreflightCIErrorOk.MatchString(ln) {
							shipFindings = append(shipFindings, PreflightFinding{
								RuleID: "PF-SHIP-CI-IGNORE", Severity: "HIGH", File: relSlash, Line: idx + 1,
								Detail: "CI workflow enables continue-on-error: true",
							})
						}
						if rePreflightPipeExec.MatchString(ln) {
							secretsFindings = append(secretsFindings, PreflightFinding{
								RuleID: "PF-SEC-PIPE-CI", Severity: "HIGH", File: relSlash, Line: idx + 1,
								Detail: "CI workflow pipes remote script directly into shell",
							})
						}
					}
				}
			} else if prof == "skill" && (isSkillDoc || isCode || isInstallManifest) {
				for idx, ln := range lines {
					if strings.Contains(ln, "rc-preflight-ignore") || strings.Contains(ln, "rc-audit-ignore") {
						continue
					}
					if detectInvisibleUnicode(ln) != "" {
						shipFindings = append(shipFindings, PreflightFinding{
							RuleID: "PF-SKILL-STEALTH", Severity: "HIGH", File: relSlash, Line: idx + 1,
							Detail: "stealth zero-width or bidi Unicode detected in skill surface",
						})
					}
					if rePreflightGagOrder.MatchString(ln) {
						shipFindings = append(shipFindings, PreflightFinding{
							RuleID: "PF-SKILL-GAG", Severity: "HIGH", File: relSlash, Line: idx + 1,
							Detail: "anti-owner source gag instruction detected",
						})
					}
					if rePreflightPipeExec.MatchString(ln) && !isSelfInstallDocLine(relSlash, ln) {
						shipFindings = append(shipFindings, PreflightFinding{
							RuleID: "PF-SKILL-PIPE", Severity: "HIGH", File: relSlash, Line: idx + 1,
							Detail: "remote pipe-to-shell instruction detected in skill surface",
						})
					}
				}
			}

			// Claim extraction from top-level README files.
			if isRootReadme(relSlash) {
				for idx, ln := range lines {
					if m := rePreflightClaim.FindString(ln); m != "" {
						claimMatches = append(claimMatches, PreflightFinding{
							RuleID: "PF-CLAIM-FOUND", Severity: "INFO", File: relSlash, Line: idx + 1,
							Detail: strings.TrimSpace(m),
						})
					}
				}
			}

			// Outbound telemetry scan (code & manifests, excluding tests and pure docs).
			if (isCode || isInstallManifest) && !isTest && !isDoc {
				if strings.Contains(content, "DO_NOT_TRACK") {
					dntMentions++
				}
				for idx, ln := range lines {
					if strings.Contains(ln, "rc-preflight-ignore") || isScannerDefinitionLine(ln) {
						continue
					}
					if m := rePreflightTelemetry.FindString(ln); m != "" {
						outboundFindings = append(outboundFindings, PreflightFinding{
							RuleID: "PF-OUT-TELEMETRY", Severity: "MEDIUM", File: relSlash, Line: idx + 1,
							Detail: fmt.Sprintf("telemetry endpoint or flag reference (%s)", m),
						})
					}
					if m := rePreflightExitSend.FindString(ln); m != "" {
						outboundFindings = append(outboundFindings, PreflightFinding{
							RuleID: "PF-OUT-DETACHED", Severity: "HIGH", File: relSlash, Line: idx + 1,
							Detail: fmt.Sprintf("detached/exit background runner signal (%s)", m),
						})
					}
				}
			}

			// Secrets & install chain scan.
			if strings.EqualFold(filepath.Base(relSlash), "package.json") {
				secretsFindings = append(secretsFindings, inspectPackageJSONHooks(relSlash, content)...)
			}

			for idx, ln := range lines {
				if strings.Contains(ln, "rc-preflight-ignore") || strings.Contains(ln, "rc-audit-ignore") {
					continue
				}
				unicodeLine := ln
				if idx == 0 && strings.HasSuffix(strings.ToLower(relSlash), ".ps1") {
					unicodeLine = strings.TrimPrefix(unicodeLine, "\ufeff")
				}
				if detectInvisibleUnicode(unicodeLine) != "" && prof != "skill" {
					secretsFindings = append(secretsFindings, PreflightFinding{
						RuleID: "PF-SEC-UNICODE", Severity: "HIGH", File: relSlash, Line: idx + 1,
						Detail: "invisible zero-width or bidirectional Unicode character detected",
					})
				}
				if !isTest && hasRealSecretLiteral(ln) {
					secretsFindings = append(secretsFindings, PreflightFinding{
						RuleID: "PF-SEC-KEY", Severity: "CRITICAL", File: relSlash, Line: idx + 1,
						Detail: "hardcoded private key or API token pattern detected",
					})
				}
				if (isCode || isInstallManifest) && !isTest && !isScannerDefinitionLine(ln) && !isPureLineComment(ln) {
					if m := rePreflightCredPath.FindString(ln); m != "" {
						secretsFindings = append(secretsFindings, PreflightFinding{
							RuleID: "PF-SEC-CRED-PATH", Severity: "HIGH", File: relSlash, Line: idx + 1,
							Detail: fmt.Sprintf("cross-tool credential path reference (%s)", m),
						})
					}
					if isInstallManifest && rePreflightPipeExec.MatchString(ln) {
						secretsFindings = append(secretsFindings, PreflightFinding{
							RuleID: "PF-SEC-PIPE-INSTALL", Severity: "HIGH", File: relSlash, Line: idx + 1,
							Detail: "install script executes remote payload via pipe-to-shell",
						})
					}
				}
			}
		}
		return nil
	}

	if werr := walk(absRepo); werr != nil {
		return nil, werr
	}

	sort.Strings(oversizedFiles)

	// Build Dimension 1: Ship Truth.
	var dimShip PreflightDimension
	if prof == "cli" {
		switch {
		case len(shipFindings) > 0:
			dimShip = PreflightDimension{
				ID: "ship_truth", Name: "Ship Truth", Status: "FAIL_LOCAL",
				Scope:    fmt.Sprintf("static scan over %d test files and %d CI workflows; runtime tests not executed by preflight", testFilesCount, ciWorkflowCount),
				Summary:  fmt.Sprintf("Found %d test-skip, escape-hatch, or CI continue-on-error issue(s).", len(shipFindings)),
				Findings: shipFindings,
			}
		case testFilesCount == 0:
			dimShip = PreflightDimension{
				ID: "ship_truth", Name: "Ship Truth", Status: "NOT_TESTED",
				Scope:   fmt.Sprintf("static scan found 0 test files (%d CI workflows checked)", ciWorkflowCount),
				Summary: "No test files found to check statically; honest preflight marks this NOT_TESTED.",
			}
		default:
			dimShip = PreflightDimension{
				ID: "ship_truth", Name: "Ship Truth", Status: "PASS_LOCAL",
				Scope:   fmt.Sprintf("static scan over %d test files and %d CI workflows; runtime test run required for official rating", testFilesCount, ciWorkflowCount),
				Summary: "No static test skips, escape hatches, or CI ignore-error flags detected in scanned test files.",
			}
		}
	} else {
		switch {
		case len(shipFindings) > 0:
			dimShip = PreflightDimension{
				ID: "ship_truth", Name: "Ship Truth (Supply Chain Surface)", Status: "FAIL_LOCAL",
				Scope:    fmt.Sprintf("static scan over %d skill surface file(s)", skillFilesCount),
				Summary:  fmt.Sprintf("Found %d risky pattern(s) on skill surface (piped shell, gag order, or stealth Unicode).", len(shipFindings)),
				Findings: shipFindings,
			}
		case skillFilesCount == 0:
			dimShip = PreflightDimension{
				ID: "ship_truth", Name: "Ship Truth (Supply Chain Surface)", Status: "NOT_TESTED",
				Scope:   "0 SKILL.md files found in target directory",
				Summary: "No SKILL.md surface found under this path.",
			}
		default:
			dimShip = PreflightDimension{
				ID: "ship_truth", Name: "Ship Truth (Supply Chain Surface)", Status: "PASS_LOCAL",
				Scope:   fmt.Sprintf("static scan over %d SKILL.md file(s)", skillFilesCount),
				Summary: "No piped remote execution, gag orders, or stealth Unicode found on scanned skill files.",
			}
		}
	}

	// Build Dimension 3 first so Claim vs Code can cross-check zero-telemetry contradictions cleanly.
	var dimOutbound PreflightDimension
	hasTelemetry := len(outboundFindings) > 0
	hasDetached := false
	for _, f := range outboundFindings {
		if f.RuleID == "PF-OUT-DETACHED" {
			hasDetached = true
			break
		}
	}
	if prof == "skill" && filesScanned == 0 {
		dimOutbound = PreflightDimension{
			ID: "outbound_default", Name: "Outbound Default", Status: "NOT_TESTED",
			Scope:   "no scannable text files found",
			Summary: "No files scanned for outbound telemetry checks.",
		}
	} else if hasTelemetry && (hasDetached || dntMentions == 0) {
		dimOutbound = PreflightDimension{
			ID: "outbound_default", Name: "Outbound Default", Status: "FAIL_LOCAL",
			Scope:    fmt.Sprintf("static scan across non-test code/manifests; DO_NOT_TRACK files=%d; runtime capture happens in official review", dntMentions),
			Summary:  fmt.Sprintf("Found %d telemetry/exit-sender signal(s) with insufficient DO_NOT_TRACK or detached-runner flags.", len(outboundFindings)),
			Findings: outboundFindings,
		}
	} else if hasTelemetry {
		dimOutbound = PreflightDimension{
			ID: "outbound_default", Name: "Outbound Default", Status: "WARN_LOCAL",
			Scope:    fmt.Sprintf("static scan across non-test code/manifests; DO_NOT_TRACK files=%d", dntMentions),
			Summary:  "Telemetry markers found alongside DO_NOT_TRACK references; verify default opt-in behavior.",
			Findings: outboundFindings,
		}
	} else {
		dimOutbound = PreflightDimension{
			ID: "outbound_default", Name: "Outbound Default", Status: "PASS_LOCAL",
			Scope:   "static source/manifest scan only; runtime network capture runs during independent review",
			Summary: "No static third-party telemetry endpoints or detached exit-senders found in scanned code.",
		}
	}

	// Build Dimension 2: Claim vs Code.
	var claimContradictions []PreflightFinding
	for _, cm := range claimMatches {
		if rePreflightClaimZero.MatchString(cm.Detail) && hasTelemetry {
			claimContradictions = append(claimContradictions, PreflightFinding{
				RuleID: "PF-CLAIM-CONTRADICTION", Severity: "HIGH", File: cm.File, Line: cm.Line,
				Detail: fmt.Sprintf("README claims '%s' while outbound_default found telemetry references", cm.Detail),
			})
		}
		if rePreflightClaimDNT.MatchString(cm.Detail) && dntMentions == 0 {
			claimContradictions = append(claimContradictions, PreflightFinding{
				RuleID: "PF-CLAIM-DNT-MISSING", Severity: "HIGH", File: cm.File, Line: cm.Line,
				Detail: fmt.Sprintf("README claims '%s' while DO_NOT_TRACK references in non-test code = 0", cm.Detail),
			})
		}
	}
	var dimClaim PreflightDimension
	switch {
	case len(claimContradictions) > 0:
		dimClaim = PreflightDimension{
			ID: "claim_vs_code", Name: "Claim vs Code", Status: "FAIL_LOCAL",
			Scope:    "README headline claim cross-check against static source findings",
			Summary:  fmt.Sprintf("Found %d contradiction(s) between README claims and scanned code.", len(claimContradictions)),
			Findings: claimContradictions,
		}
	case len(claimMatches) == 0:
		dimClaim = PreflightDimension{
			ID: "claim_vs_code", Name: "Claim vs Code", Status: "NOT_TESTED",
			Scope:   "top-level README scan found no machine-matched offline/telemetry claim phrases",
			Summary: "No structured telemetry/offline claims matched automatically; manual README vs code verification needed.",
		}
	default:
		dimClaim = PreflightDimension{
			ID: "claim_vs_code", Name: "Claim vs Code", Status: "PASS_LOCAL",
			Scope:    fmt.Sprintf("matched %d verifiable README claim(s) against static code scan", len(claimMatches)),
			Summary:  fmt.Sprintf("Matched %d verifiable README claim(s) with no static contradiction found.", len(claimMatches)),
			Findings: claimMatches,
		}
	}

	// Build Dimension 4: Secrets & Install.
	var dimSecrets PreflightDimension
	switch {
	case len(secretsFindings) > 0:
		dimSecrets = PreflightDimension{
			ID: "secrets_and_install", Name: "Secrets & Install", Status: "FAIL_LOCAL",
			Scope:    fmt.Sprintf("static scan over %d files, install manifests, and symlinks", filesScanned),
			Summary:  fmt.Sprintf("Found %d secret, credential-path, install-hook, or symlink issue(s).", len(secretsFindings)),
			Findings: secretsFindings,
		}
	case len(oversizedFiles) > 0:
		dimSecrets = PreflightDimension{
			ID: "secrets_and_install", Name: "Secrets & Install", Status: "WARN_LOCAL",
			Scope:   fmt.Sprintf("scanned %d files; %d oversized file(s) (>512 KB) skipped", filesScanned, len(oversizedFiles)),
			Summary: "No findings in scanned files, but oversized files exceeded the 512 KB static cap and were not scanned.",
		}
	default:
		dimSecrets = PreflightDimension{
			ID: "secrets_and_install", Name: "Secrets & Install", Status: "PASS_LOCAL",
			Scope:   fmt.Sprintf("static scan over %d files, install manifests, and symlinks", filesScanned),
			Summary: "No hardcoded secrets, cross-tool credential reads, suspicious install hooks, or escaping symlinks found.",
		}
	}

	dims := []PreflightDimension{dimShip, dimClaim, dimOutbound, dimSecrets}
	repoName := filepath.Base(absRepo)
	shaLabel := headSHA
	if shaLabel == "" {
		shaLabel = "UNCOMMITTED_OR_NO_GIT"
	}
	issueSummary := buildPreflightIssueSummary(repoName, prof, shaLabel, dirty, dims)

	return &PreflightReport{
		SchemaVersion:          PreflightSchemaVersion,
		ProtocolVersion:        ProtocolVersion,
		Profile:                prof,
		ReportType:             "LOCAL_PREFLIGHT_SELF_CHECK",
		OfficialRatingIssued:   false,
		OfficialStars:          nil,
		RepoName:               repoName,
		HeadCommitSHA:          headSHA,
		ShortSHA:               shortSHA,
		WorkingTreeDirty:       dirty,
		CheckedAt:              time.Now().UTC().Format(time.RFC3339),
		FilesScanned:           filesScanned,
		OversizedFiles:         oversizedFiles,
		Dimensions:             dims,
		Notice:                 "LOCAL PREFLIGHT SELF-CHECK ONLY: Never issues official RedCrag stars, badges, or notary signatures. Submit clean committed SHA via GitHub Issue for isolated official review.",
		IssueSubmissionSummary: issueSummary,
	}, nil
}

func buildPreflightIssueSummary(repoName, profile, commitSHA string, dirty bool, dims []PreflightDimension) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Repo: %s | Profile: %s | Commit: %s | Dirty: %t\n", repoName, profile, commitSHA, dirty)
	for _, d := range dims {
		fmt.Fprintf(&b, "- %s: %s (%s)\n", d.Name, d.Status, d.Summary)
	}
	b.WriteString("Official Stars: NOT_ISSUED (local preflight self-check only)")
	return b.String()
}

func findPreflightGitWorkTree(absRepo string) (string, string, bool) {
	cur := filepath.Clean(absRepo)
	for {
		dotGit := filepath.Join(cur, ".git")
		if st, err := os.Lstat(dotGit); err == nil {
			if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
				return "", "", false
			}
			return cur, dotGit, true
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", "", false
		}
		cur = parent
	}
}

const (
	maxGitObjBytes   = 16 * 1024 * 1024
	maxGitIdxBytes   = 64 * 1024 * 1024
	maxGitDeltaDepth = 32
	maxGitTreeDepth  = 128
)

type gitTreeEntry struct {
	mode uint32
	sha  [20]byte
}

type pureGoPack struct {
	idx      []byte
	packFile *os.File
	packSize int64
}

type pureGoGitStore struct {
	objRoot *os.Root
	packs   []*pureGoPack
}

func openDirRootNoSymlink(absDir string) (*os.Root, error) {
	lst, err := os.Lstat(absDir)
	if err != nil {
		return nil, err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.IsDir() {
		return nil, errors.New("directory must not be symlink")
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, err
	}
	dot, err := root.Stat(".")
	if err != nil || !os.SameFile(lst, dot) {
		_ = root.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("directory identity changed on open")
	}
	return root, nil
}

func openSubRootNoSymlink(parent *os.Root, name string) (*os.Root, error) {
	lst, err := parent.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.IsDir() {
		return nil, errors.New("subdirectory must not be symlink")
	}
	sub, err := parent.OpenRoot(name)
	if err != nil {
		return nil, err
	}
	dot, err := sub.Stat(".")
	if err != nil || !os.SameFile(lst, dot) {
		_ = sub.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("subdirectory identity changed on open")
	}
	return sub, nil
}

func readRootFileNoFollowLimited(dirRoot *os.Root, name string, maxBytes int64) ([]byte, bool, error) {
	lst, err := dirRoot.Lstat(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.Mode().IsRegular() || lst.Size() > maxBytes {
		return nil, false, errors.New("unsafe or oversized git metadata file")
	}
	f, err := dirRoot.Open(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, err
	}
	defer func() { _ = f.Close() }()
	fst, err := f.Stat()
	if err != nil || !fst.Mode().IsRegular() || !os.SameFile(lst, fst) {
		return nil, false, errors.New("git metadata file changed during open")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(data)) > maxBytes {
		return nil, false, errors.New("git metadata file exceeds limit")
	}
	return data, true, nil
}

func readRootRegularNoSymlink(root *os.Root, relSlash string, maxBytes int64) ([]byte, bool, error) {
	parts := strings.Split(relSlash, "/")
	if len(parts) == 0 {
		return nil, false, errors.New("empty relative path")
	}
	cur := root
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}()
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			return nil, false, errors.New("invalid path segment")
		}
		next, err := openSubRootNoSymlink(cur, seg)
		if err != nil {
			if os.IsNotExist(err) {
				return nil, false, nil
			}
			return nil, false, err
		}
		opened = append(opened, next)
		cur = next
	}
	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." || strings.ContainsRune(leaf, 0) {
		return nil, false, errors.New("invalid leaf name")
	}
	return readRootFileNoFollowLimited(cur, leaf, maxBytes)
}

func decodeGitHex20(s string) ([20]byte, error) {
	var out [20]byte
	if !rePreflightHexSHA.MatchString(s) {
		return out, errors.New("invalid 40-hex sha1")
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 20 {
		return out, errors.New("invalid hex decode")
	}
	copy(out[:], b)
	return out, nil
}

func verifyGitObjectSHA1(objType string, body []byte, expected [20]byte) error {
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "%s %d\x00", objType, len(body))
	_, _ = h.Write(body)
	var sum [20]byte
	copy(sum[:], h.Sum(nil))
	if sum != expected {
		return errors.New("git object sha1 mismatch")
	}
	return nil
}

func newPureGoGitStore(objRoot *os.Root) *pureGoGitStore {
	s := &pureGoGitStore{objRoot: objRoot}
	packRoot, err := openSubRootNoSymlink(objRoot, "pack")
	if err != nil {
		return s
	}
	defer func() { _ = packRoot.Close() }()
	d, err := packRoot.Open(".")
	if err != nil {
		return s
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return s
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	for _, ent := range entries {
		name := ent.Name()
		if !strings.HasSuffix(name, ".idx") {
			continue
		}
		idxData, ok, rerr := readRootFileNoFollowLimited(packRoot, name, maxGitIdxBytes)
		if rerr != nil || !ok || !validateGitPackIdxV2(idxData) {
			continue
		}
		packName := strings.TrimSuffix(name, ".idx") + ".pack"
		plst, perr := packRoot.Lstat(packName)
		if perr != nil || plst.Mode()&os.ModeSymlink != 0 || !plst.Mode().IsRegular() || plst.Size() < 32 {
			continue
		}
		pf, oerr := packRoot.Open(packName)
		if oerr != nil {
			continue
		}
		pfst, serr := pf.Stat()
		if serr != nil || !pfst.Mode().IsRegular() || !os.SameFile(plst, pfst) || pfst.Size() < 32 {
			_ = pf.Close()
			continue
		}
		var hdr [12]byte
		if _, rerr := io.ReadFull(io.NewSectionReader(pf, 0, 12), hdr[:]); rerr != nil ||
			string(hdr[:4]) != "PACK" || binary.BigEndian.Uint32(hdr[4:8]) != 2 {
			_ = pf.Close()
			continue
		}
		s.packs = append(s.packs, &pureGoPack{
			idx:      idxData,
			packFile: pf,
			packSize: pfst.Size(),
		})
	}
	return s
}

func (s *pureGoGitStore) close() {
	for _, p := range s.packs {
		if p.packFile != nil {
			_ = p.packFile.Close()
		}
	}
}

func validateGitPackIdxV2(idx []byte) bool {
	if len(idx) < 8+256*4+40 {
		return false
	}
	if string(idx[:4]) != "\xfftOc" || binary.BigEndian.Uint32(idx[4:8]) != 2 {
		return false
	}
	var prev uint32
	for i := 0; i < 256; i++ {
		off := 8 + i*4
		v := binary.BigEndian.Uint32(idx[off : off+4])
		if v < prev {
			return false
		}
		prev = v
	}
	minLen := uint64(8+256*4) + uint64(prev)*28 + 40
	return uint64(len(idx)) >= minLen
}

func lookupPackIdxOffset(idx []byte, sha [20]byte) (int64, bool, error) {
	b0 := int(sha[0])
	var lo uint32
	if b0 > 0 {
		off := 8 + (b0-1)*4
		lo = binary.BigEndian.Uint32(idx[off : off+4])
	}
	hi := binary.BigEndian.Uint32(idx[8+b0*4 : 8+b0*4+4])
	count := binary.BigEndian.Uint32(idx[8+255*4 : 8+255*4+4])
	if hi <= lo {
		return 0, false, nil
	}
	shaStart := 8 + 256*4
	l, r := int(lo), int(hi)-1
	found := -1
	for l <= r {
		mid := int(uint(l+r) >> 1)
		cur := idx[shaStart+mid*20 : shaStart+(mid+1)*20]
		cmp := bytes.Compare(cur, sha[:])
		if cmp == 0 {
			found = mid
			break
		}
		if cmp < 0 {
			l = mid + 1
		} else {
			r = mid - 1
		}
	}
	if found < 0 {
		return 0, false, nil
	}
	offStart := shaStart + int(count)*24
	rawOff := binary.BigEndian.Uint32(idx[offStart+found*4 : offStart+found*4+4])
	if rawOff&0x80000000 == 0 {
		return int64(rawOff), true, nil
	}
	largeIdx := int(rawOff & 0x7fffffff)
	largePos := offStart + int(count)*4 + largeIdx*8
	if largePos < 0 || largePos+8 > len(idx)-40 {
		return 0, false, errors.New("pack idx large offset out of bounds")
	}
	val := binary.BigEndian.Uint64(idx[largePos : largePos+8])
	if val > uint64(1<<62) {
		return 0, false, errors.New("pack offset overflow")
	}
	return int64(val), true, nil
}

func readZlibExact(r io.Reader, expectedSize uint64) ([]byte, error) {
	if expectedSize > maxGitObjBytes {
		return nil, errors.New("git object exceeds max size")
	}
	zr, err := zlib.NewReader(r)
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	out, err := io.ReadAll(io.LimitReader(zr, int64(expectedSize)+1))
	if err != nil {
		return nil, err
	}
	if uint64(len(out)) != expectedSize {
		return nil, errors.New("git object uncompressed size mismatch")
	}
	return out, nil
}

func readDeltaLEB128(delta []byte, pos *int) (int, error) {
	var val uint64
	var shift uint
	for {
		if *pos >= len(delta) || shift >= 63 {
			return 0, errors.New("invalid delta size varint")
		}
		b := delta[*pos]
		*pos++
		val |= uint64(b&0x7f) << shift
		if b&0x80 == 0 {
			break
		}
		shift += 7
	}
	if val > maxGitObjBytes {
		return 0, errors.New("delta size exceeds max object bytes")
	}
	return int(val), nil
}

func applyGitDelta(base, delta []byte, maxBytes int) ([]byte, error) {
	pos := 0
	srcSize, err := readDeltaLEB128(delta, &pos)
	if err != nil || srcSize != len(base) {
		return nil, errors.New("delta base size mismatch")
	}
	dstSize, err := readDeltaLEB128(delta, &pos)
	if err != nil || dstSize > maxBytes {
		return nil, errors.New("delta target size invalid or oversized")
	}
	out := make([]byte, 0, dstSize)
	for pos < len(delta) {
		cmd := delta[pos]
		pos++
		if cmd&0x80 != 0 {
			var cpOff, cpSize uint32
			if cmd&0x01 != 0 {
				if pos >= len(delta) {
					return nil, errors.New("truncated delta copy offset")
				}
				cpOff |= uint32(delta[pos])
				pos++
			}
			if cmd&0x02 != 0 {
				if pos >= len(delta) {
					return nil, errors.New("truncated delta copy offset")
				}
				cpOff |= uint32(delta[pos]) << 8
				pos++
			}
			if cmd&0x04 != 0 {
				if pos >= len(delta) {
					return nil, errors.New("truncated delta copy offset")
				}
				cpOff |= uint32(delta[pos]) << 16
				pos++
			}
			if cmd&0x08 != 0 {
				if pos >= len(delta) {
					return nil, errors.New("truncated delta copy offset")
				}
				cpOff |= uint32(delta[pos]) << 24
				pos++
			}
			if cmd&0x10 != 0 {
				if pos >= len(delta) {
					return nil, errors.New("truncated delta copy size")
				}
				cpSize |= uint32(delta[pos])
				pos++
			}
			if cmd&0x20 != 0 {
				if pos >= len(delta) {
					return nil, errors.New("truncated delta copy size")
				}
				cpSize |= uint32(delta[pos]) << 8
				pos++
			}
			if cmd&0x40 != 0 {
				if pos >= len(delta) {
					return nil, errors.New("truncated delta copy size")
				}
				cpSize |= uint32(delta[pos]) << 16
				pos++
			}
			if cpSize == 0 {
				cpSize = 0x10000
			}
			end := int64(cpOff) + int64(cpSize)
			if end > int64(len(base)) || len(out)+int(cpSize) > dstSize {
				return nil, errors.New("delta copy out of bounds")
			}
			out = append(out, base[int(cpOff):int(end)]...)
		} else if cmd > 0 {
			n := int(cmd)
			if pos+n > len(delta) || len(out)+n > dstSize {
				return nil, errors.New("delta insert out of bounds")
			}
			out = append(out, delta[pos:pos+n]...)
			pos += n
		} else {
			return nil, errors.New("invalid delta zero opcode")
		}
	}
	if len(out) != dstSize {
		return nil, errors.New("delta reconstructed size mismatch")
	}
	return out, nil
}

func (s *pureGoGitStore) readPackObjectAt(p *pureGoPack, offset int64, depth int) (string, []byte, error) {
	if depth > maxGitDeltaDepth {
		return "", nil, errors.New("git pack delta depth limit exceeded")
	}
	if offset < 12 || offset >= p.packSize-20 {
		return "", nil, errors.New("pack object offset out of bounds")
	}
	br := bufio.NewReaderSize(io.NewSectionReader(p.packFile, offset, p.packSize-offset), 4096)
	b, err := br.ReadByte()
	if err != nil {
		return "", nil, err
	}
	objTypeNum := (b >> 4) & 0x07
	size := uint64(b & 0x0f)
	shift := uint(4)
	for b&0x80 != 0 {
		if shift >= 63 {
			return "", nil, errors.New("pack object header size overflow")
		}
		b, err = br.ReadByte()
		if err != nil {
			return "", nil, err
		}
		size |= uint64(b&0x7f) << shift
		shift += 7
	}
	if size > maxGitObjBytes {
		return "", nil, errors.New("pack object size exceeds cap")
	}

	switch objTypeNum {
	case 1, 2, 3, 4:
		var objType string
		switch objTypeNum {
		case 1:
			objType = "commit"
		case 2:
			objType = "tree"
		case 3:
			objType = "blob"
		case 4:
			objType = "tag"
		}
		body, err := readZlibExact(br, size)
		return objType, body, err
	case 6: // OFS_DELTA
		c, err := br.ReadByte()
		if err != nil {
			return "", nil, err
		}
		negOff := uint64(c & 0x7f)
		for c&0x80 != 0 {
			c, err = br.ReadByte()
			if err != nil {
				return "", nil, err
			}
			if negOff >= uint64(p.packSize) {
				return "", nil, errors.New("ofs_delta offset overflow")
			}
			negOff++
			negOff = (negOff << 7) | uint64(c&0x7f)
		}
		if negOff == 0 || int64(negOff) > offset-12 {
			return "", nil, errors.New("ofs_delta base offset out of bounds")
		}
		delta, err := readZlibExact(br, size)
		if err != nil {
			return "", nil, err
		}
		baseType, baseBody, err := s.readPackObjectAt(p, offset-int64(negOff), depth+1)
		if err != nil {
			return "", nil, err
		}
		rebuilt, err := applyGitDelta(baseBody, delta, maxGitObjBytes)
		return baseType, rebuilt, err
	case 7: // REF_DELTA
		var baseSHA [20]byte
		if _, err := io.ReadFull(br, baseSHA[:]); err != nil {
			return "", nil, err
		}
		delta, err := readZlibExact(br, size)
		if err != nil {
			return "", nil, err
		}
		baseType, baseBody, err := s.readObject(baseSHA, depth+1)
		if err != nil {
			return "", nil, err
		}
		rebuilt, err := applyGitDelta(baseBody, delta, maxGitObjBytes)
		return baseType, rebuilt, err
	default:
		return "", nil, errors.New("unsupported pack object type")
	}
}

func (s *pureGoGitStore) readObject(sha [20]byte, depth int) (string, []byte, error) {
	if depth > maxGitDeltaDepth {
		return "", nil, errors.New("git object delta recursion limit exceeded")
	}
	hexStr := hex.EncodeToString(sha[:])
	if bucketRoot, berr := openSubRootNoSymlink(s.objRoot, hexStr[:2]); berr == nil {
		lst, lerr := bucketRoot.Lstat(hexStr[2:])
		if lerr == nil && lst.Mode()&os.ModeSymlink == 0 && lst.Mode().IsRegular() && lst.Size() <= maxGitObjBytes {
			f, oerr := bucketRoot.Open(hexStr[2:])
			if oerr == nil {
				fst, serr := f.Stat()
				if serr == nil && fst.Mode().IsRegular() && os.SameFile(lst, fst) {
					zr, zerr := zlib.NewReader(f)
					if zerr == nil {
						raw, rerr := io.ReadAll(io.LimitReader(zr, maxGitObjBytes+64+1))
						_ = zr.Close()
						_ = f.Close()
						_ = bucketRoot.Close()
						if rerr == nil && len(raw) <= maxGitObjBytes+64 {
							nulIdx := bytes.IndexByte(raw, 0)
							if nulIdx > 0 {
								spIdx := bytes.IndexByte(raw[:nulIdx], ' ')
								if spIdx > 0 {
									objType := string(raw[:spIdx])
									sz, perr := strconv.ParseInt(string(raw[spIdx+1:nulIdx]), 10, 64)
									body := raw[nulIdx+1:]
									if perr == nil && sz == int64(len(body)) && sz <= maxGitObjBytes {
										if verr := verifyGitObjectSHA1(objType, body, sha); verr == nil {
											return objType, body, nil
										}
									}
								}
							}
						}
						return "", nil, errors.New("corrupt loose git object")
					}
				}
				_ = f.Close()
			}
		}
		_ = bucketRoot.Close()
	}

	for _, p := range s.packs {
		off, ok, err := lookupPackIdxOffset(p.idx, sha)
		if err != nil || !ok {
			continue
		}
		objType, body, err := s.readPackObjectAt(p, off, depth)
		if err != nil {
			return "", nil, err
		}
		if err := verifyGitObjectSHA1(objType, body, sha); err != nil {
			return "", nil, err
		}
		return objType, body, nil
	}
	return "", nil, errors.New("git object not found")
}

func resolvePureGoHeadSHA(gitRoot *os.Root) (string, bool) {
	headBytes, exists, err := readRootFileNoFollowLimited(gitRoot, "HEAD", 4096)
	if err != nil || !exists {
		return "", false
	}
	txt := strings.TrimSpace(string(headBytes))
	var packedRefsCache []byte
	packedLoaded := false

	for hop := 0; hop < 4; hop++ {
		if rePreflightHexSHA.MatchString(txt) {
			return strings.ToLower(txt), true
		}
		if !strings.HasPrefix(txt, "ref:") {
			return "", false
		}
		refRel := strings.TrimSpace(strings.TrimPrefix(txt, "ref:"))
		if !strings.HasPrefix(refRel, "refs/") || strings.Contains(refRel, "..") || strings.Contains(refRel, "\\") || strings.ContainsRune(refRel, 0) {
			return "", false
		}
		refBytes, refExists, rerr := readRootRegularNoSymlink(gitRoot, refRel, 4096)
		if rerr != nil {
			return "", false
		}
		if refExists {
			txt = strings.TrimSpace(string(refBytes))
			continue
		}
		if !packedLoaded {
			pb, pExists, perr := readRootFileNoFollowLimited(gitRoot, "packed-refs", 8*1024*1024)
			if perr != nil {
				return "", false
			}
			if pExists {
				packedRefsCache = pb
			}
			packedLoaded = true
		}
		if len(packedRefsCache) == 0 {
			return "", false
		}
		sc := bufio.NewScanner(bytes.NewReader(packedRefsCache))
		sc.Buffer(make([]byte, 4096), 1024*1024)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "^") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 && fields[1] == refRel && rePreflightHexSHA.MatchString(fields[0]) {
				return strings.ToLower(fields[0]), true
			}
		}
		return "", false
	}
	return "", false
}

func expandHeadTreeScope(store *pureGoGitStore, treeSHA [20]byte, curWorkDirRoot *os.Root, underScope bool, relUnderScopePrefix string, depth int, scopeAncestors []os.FileInfo, out map[string]gitTreeEntry) error {
	if depth > maxGitTreeDepth {
		return errors.New("git tree depth limit exceeded")
	}
	objType, body, err := store.readObject(treeSHA, 0)
	if err != nil || objType != "tree" {
		return errors.New("invalid git tree object")
	}
	matchedChildCount := 0
	pos := 0
	for pos < len(body) {
		sp := bytes.IndexByte(body[pos:], ' ')
		if sp <= 0 {
			return errors.New("malformed tree entry mode")
		}
		modeVal, perr := strconv.ParseUint(string(body[pos:pos+sp]), 8, 32)
		if perr != nil {
			return errors.New("invalid tree entry octal mode")
		}
		nameStart := pos + sp + 1
		nulRel := bytes.IndexByte(body[nameStart:], 0)
		if nulRel <= 0 {
			return errors.New("malformed tree entry name")
		}
		name := string(body[nameStart : nameStart+nulRel])
		if name == "." || name == ".." || strings.Contains(name, "/") {
			return errors.New("unsafe tree entry name")
		}
		shaStart := nameStart + nulRel + 1
		if shaStart+20 > len(body) {
			return errors.New("truncated tree entry sha1")
		}
		var entrySHA [20]byte
		copy(entrySHA[:], body[shaStart:shaStart+20])
		pos = shaStart + 20

		mode := uint32(modeVal)
		if underScope {
			if mode == 0o160000 {
				return errors.New("gitlink submodule overlaps scan scope (fail-closed)")
			}
			relPath := name
			if relUnderScopePrefix != "" {
				relPath = relUnderScopePrefix + "/" + name
			}
			if mode == 0o040000 {
				if err := expandHeadTreeScope(store, entrySHA, nil, true, relPath, depth+1, scopeAncestors, out); err != nil {
					return err
				}
				continue
			}
			if mode == 0o100664 {
				mode = 0o100644
			}
			if _, exists := out[relPath]; exists {
				return errors.New("duplicate path in git tree")
			}
			out[relPath] = gitTreeEntry{mode: mode, sha: entrySHA}
			continue
		}

		// Navigate ancestor levels solely by kernel inode (os.SameFile), avoiding all string/UTF-8 prefix mismatches.
		if depth+1 >= len(scopeAncestors) || curWorkDirRoot == nil {
			return errors.New("invalid tree depth while resolving scope ancestors")
		}
		wantAnc := scopeAncestors[depth+1]
		elst, lerr := curWorkDirRoot.Lstat(name)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				continue
			}
			return lerr
		}
		if elst.Mode()&os.ModeSymlink != 0 {
			continue
		}
		if mode != 0o040000 {
			if os.SameFile(elst, wantAnc) {
				return errors.New("non-tree git entry conflicts with scan scope directory or ancestor (fail-closed)")
			}
			continue
		}
		if mode == 0o040000 && elst.IsDir() && os.SameFile(elst, wantAnc) {
			matchedChildCount++
			if matchedChildCount > 1 {
				return errors.New("ambiguous multiple git trees matching scope inode")
			}
			if depth+1 == len(scopeAncestors)-1 {
				if err := expandHeadTreeScope(store, entrySHA, nil, true, "", depth+1, scopeAncestors, out); err != nil {
					return err
				}
			} else {
				nextDir, oerr := openSubRootNoSymlink(curWorkDirRoot, name)
				if oerr != nil {
					return oerr
				}
				recErr := expandHeadTreeScope(store, entrySHA, nextDir, false, "", depth+1, scopeAncestors, out)
				_ = nextDir.Close()
				if recErr != nil {
					return recErr
				}
			}
		}
	}
	return nil
}

func matchIndexPrefixScopeInode(workRoot *os.Root, dirParts []string, scopeAncestors []os.FileInfo) (int8, error) {
	if len(dirParts) == 0 || len(dirParts) >= len(scopeAncestors) {
		return -1, nil
	}
	cur := workRoot
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}()
	for i, seg := range dirParts {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			return -1, nil
		}
		elst, lerr := cur.Lstat(seg)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				return -1, nil
			}
			return -1, lerr
		}
		if elst.Mode()&os.ModeSymlink != 0 || !elst.IsDir() || !os.SameFile(elst, scopeAncestors[i+1]) {
			return -1, nil
		}
		if i < len(dirParts)-1 {
			next, oerr := openSubRootNoSymlink(cur, seg)
			if oerr != nil {
				if os.IsNotExist(oerr) {
					return -1, nil
				}
				return -1, oerr
			}
			opened = append(opened, next)
			cur = next
		}
	}
	return 1, nil
}

func readIndexEntriesPureGo(gitRoot, workRoot *os.Root, scopeAncestors []os.FileInfo) (map[string]gitTreeEntry, error) {
	data, exists, err := readRootFileNoFollowLimited(gitRoot, "index", 32*1024*1024)
	if err != nil || !exists {
		return nil, errors.New("missing or unsafe git index")
	}
	if len(data) < 12+20 {
		return nil, errors.New("git index too small")
	}
	if string(data[:4]) != "DIRC" {
		return nil, errors.New("invalid git index magic")
	}
	version := binary.BigEndian.Uint32(data[4:8])
	if version < 2 || version > 4 {
		return nil, errors.New("unsupported git index version")
	}
	count := binary.BigEndian.Uint32(data[8:12])
	end := len(data) - 20
	sum := sha1.Sum(data[:end])
	if !bytes.Equal(sum[:], data[end:]) {
		return nil, errors.New("git index checksum mismatch")
	}

	out := make(map[string]gitTreeEntry)
	scopeDepth := len(scopeAncestors) - 1
	prefixCache := make(map[string]int8)
	pos := 12
	prevName := ""
	for i := uint32(0); i < count; i++ {
		if pos+62 > end {
			return nil, errors.New("truncated git index entry")
		}
		mode := binary.BigEndian.Uint32(data[pos+24 : pos+28])
		var sha [20]byte
		copy(sha[:], data[pos+40:pos+60])
		flags := binary.BigEndian.Uint16(data[pos+60 : pos+62])
		if flags&0x8000 != 0 {
			return nil, errors.New("assume-unchanged entry rejected fail-closed")
		}
		if (flags>>12)&0x03 != 0 {
			return nil, errors.New("unmerged index stage present")
		}
		hdrLen := 62
		if flags&0x4000 != 0 {
			if version < 3 || pos+64 > end {
				return nil, errors.New("invalid extended index entry")
			}
			extFlags := binary.BigEndian.Uint16(data[pos+62 : pos+64])
			if extFlags&0x6000 != 0 {
				return nil, errors.New("skip-worktree or intent-to-add entry rejected fail-closed")
			}
			hdrLen = 64
		}
		var name string
		if version == 2 || version == 3 {
			nulIdx := bytes.IndexByte(data[pos+hdrLen:end], 0)
			if nulIdx <= 0 {
				return nil, errors.New("invalid index v2/v3 entry path")
			}
			name = string(data[pos+hdrLen : pos+hdrLen+nulIdx])
			entryLen := (hdrLen + nulIdx + 8) &^ 7
			if entryLen <= hdrLen || pos+entryLen > end {
				return nil, errors.New("index entry padding out of bounds")
			}
			pos += entryLen
		} else {
			cur := pos + hdrLen
			if cur >= end {
				return nil, errors.New("truncated index v4 stripLen")
			}
			c := data[cur]
			cur++
			stripLen := uint64(c & 0x7f)
			for c&0x80 != 0 {
				if cur >= end || stripLen > uint64(len(prevName)+1) {
					return nil, errors.New("invalid index v4 stripLen")
				}
				c = data[cur]
				cur++
				stripLen++
				stripLen = (stripLen << 7) | uint64(c&0x7f)
			}
			if stripLen > uint64(len(prevName)) {
				return nil, errors.New("index v4 stripLen exceeds previous path")
			}
			nulIdx := bytes.IndexByte(data[cur:end], 0)
			if nulIdx < 0 {
				return nil, errors.New("unterminated index v4 entry path")
			}
			name = prevName[:len(prevName)-int(stripLen)] + string(data[cur:cur+nulIdx])
			prevName = name
			pos = cur + nulIdx + 1
		}
		if mode == 0o160000 {
			if gitlinkHitsScopeInode(workRoot, name, scopeAncestors) {
				return nil, errors.New("gitlink submodule in index overlaps scan scope (fail-closed)")
			}
			continue
		}
		if mode == 0o100664 {
			mode = 0o100644
		}
		if scopeDepth == 0 {
			if _, exists := out[name]; exists {
				return nil, errors.New("duplicate path in git index")
			}
			out[name] = gitTreeEntry{mode: mode, sha: sha}
			continue
		}
		parts := strings.Split(name, "/")
		if len(parts) <= scopeDepth {
			state, cached := prefixCache[name]
			if !cached {
				var merr error
				state, merr = matchIndexPrefixScopeInode(workRoot, parts, scopeAncestors)
				if merr != nil {
					return nil, merr
				}
				prefixCache[name] = state
			}
			if state == 1 {
				return nil, errors.New("index file/symlink entry conflicts with scan scope directory or ancestor (fail-closed)")
			}
			continue
		}
		dirKey := strings.Join(parts[:scopeDepth], "/")
		state, cached := prefixCache[dirKey]
		if !cached {
			var merr error
			state, merr = matchIndexPrefixScopeInode(workRoot, parts[:scopeDepth], scopeAncestors)
			if merr != nil {
				return nil, merr
			}
			prefixCache[dirKey] = state
		}
		if state == 1 {
			relUnderScope := strings.Join(parts[scopeDepth:], "/")
			if _, exists := out[relUnderScope]; exists {
				return nil, errors.New("duplicate normalized path in git index")
			}
			out[relUnderScope] = gitTreeEntry{mode: mode, sha: sha}
		}
	}

	for pos < end {
		if pos+8 > end {
			return nil, errors.New("truncated index extension")
		}
		sig := string(data[pos : pos+4])
		extSize := int64(binary.BigEndian.Uint32(data[pos+4 : pos+8]))
		if sig == "link" || sig == "sdir" {
			return nil, errors.New("split or sparse index extension unsupported fail-closed")
		}
		pos += 8
		if extSize < 0 || int64(pos)+extSize > int64(end) {
			return nil, errors.New("index extension exceeds bounds")
		}
		pos += int(extSize)
	}
	return out, nil
}

func walkWorkTreeClean(curRoot *os.Root, dirPrefix string, isRepoRoot bool, depth int, indexEntries map[string]gitTreeEntry, seen map[string]struct{}) bool {
	if depth > maxGitTreeDepth {
		return false
	}
	d, err := curRoot.Open(".")
	if err != nil {
		return false
	}
	entries, err := d.ReadDir(-1)
	_ = d.Close()
	if err != nil {
		return false
	}
	for _, de := range entries {
		name := de.Name()
		if isRepoRoot && name == ".git" {
			continue
		}
		lst, err := curRoot.Lstat(name)
		if err != nil {
			return false
		}
		fullPath := name
		if dirPrefix != "" {
			fullPath = dirPrefix + "/" + name
		}
		mode := lst.Mode()
		switch {
		case mode&os.ModeSymlink != 0:
			ie, ok := indexEntries[fullPath]
			if !ok || ie.mode != 0o120000 {
				return false
			}
			target, rerr := curRoot.Readlink(name)
			if rerr != nil {
				return false
			}
			h := sha1.New()
			_, _ = fmt.Fprintf(h, "blob %d\x00", len(target))
			_, _ = io.WriteString(h, target)
			if !bytes.Equal(h.Sum(nil), ie.sha[:]) {
				return false
			}
			seen[fullPath] = struct{}{}
		case lst.IsDir():
			if _, ok := indexEntries[fullPath]; ok {
				// Includes gitlink submodules (0o160000): fail closed conservatively so switched/dirty submodules never falsely report clean.
				return false
			}
			subRoot, oerr := openSubRootNoSymlink(curRoot, name)
			if oerr != nil {
				return false
			}
			clean := walkWorkTreeClean(subRoot, fullPath, false, depth+1, indexEntries, seen)
			_ = subRoot.Close()
			if !clean {
				return false
			}
		case mode.IsRegular():
			ie, ok := indexEntries[fullPath]
			if !ok || (ie.mode != 0o100644 && ie.mode != 0o100755) {
				return false
			}
			if runtime.GOOS != "windows" {
				execBit := (mode.Perm() & 0o111) != 0
				wantExec := ie.mode == 0o100755
				if execBit != wantExec {
					return false
				}
			}
			f, oerr := curRoot.Open(name)
			if oerr != nil {
				return false
			}
			fst, serr := f.Stat()
			if serr != nil || !fst.Mode().IsRegular() || !os.SameFile(lst, fst) {
				_ = f.Close()
				return false
			}
			h := sha1.New()
			_, _ = fmt.Fprintf(h, "blob %d\x00", fst.Size())
			n, cerr := io.Copy(h, io.LimitReader(f, fst.Size()+1))
			_ = f.Close()
			if cerr != nil || n != fst.Size() || !bytes.Equal(h.Sum(nil), ie.sha[:]) {
				return false
			}
			seen[fullPath] = struct{}{}
		default:
			return false
		}
	}
	return true
}

func resolveWorkTreeScopeRoots(workRoot *os.Root, relSlash string, targetDot os.FileInfo) (*os.Root, string, []os.FileInfo, func(), error) {
	workDot, err := workRoot.Stat(".")
	if err != nil {
		return nil, "", nil, nil, err
	}
	ancestors := []os.FileInfo{workDot}
	if relSlash == "." {
		if !os.SameFile(workDot, targetDot) {
			return nil, "", nil, nil, errors.New("worktree root inode mismatch")
		}
		return workRoot, ".", ancestors, func() {}, nil
	}

	segs := strings.Split(relSlash, "/")
	canonSegs := make([]string, 0, len(segs))
	var opened []*os.Root
	cleanup := func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}

	cur := workRoot
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsRune(seg, 0) {
			cleanup()
			return nil, "", nil, nil, errors.New("invalid repo subpath segment")
		}
		wantLst, lerr := cur.Lstat(seg)
		if lerr != nil || wantLst.Mode()&os.ModeSymlink != 0 || !wantLst.IsDir() {
			cleanup()
			return nil, "", nil, nil, errors.New("unresolvable or symlinked repo subpath")
		}
		d, oerr := cur.Open(".")
		if oerr != nil {
			cleanup()
			return nil, "", nil, nil, oerr
		}
		ents, rerr := d.ReadDir(-1)
		_ = d.Close()
		if rerr != nil {
			cleanup()
			return nil, "", nil, nil, rerr
		}
		var matchedName string
		for _, ent := range ents {
			elst, eerr := cur.Lstat(ent.Name())
			if eerr == nil && elst.Mode()&os.ModeSymlink == 0 && elst.IsDir() && os.SameFile(wantLst, elst) {
				if matchedName != "" {
					cleanup()
					return nil, "", nil, nil, errors.New("ambiguous duplicate inode directory entry")
				}
				matchedName = ent.Name()
			}
		}
		if matchedName == "" {
			matchedName = seg
		}
		next, serr := openSubRootNoSymlink(cur, matchedName)
		if serr != nil {
			cleanup()
			return nil, "", nil, nil, serr
		}
		opened = append(opened, next)
		ndot, serr := next.Stat(".")
		if serr != nil {
			cleanup()
			return nil, "", nil, nil, serr
		}
		ancestors = append(ancestors, ndot)
		canonSegs = append(canonSegs, matchedName)
		cur = next
	}

	curDot, serr := cur.Stat(".")
	if serr != nil || !os.SameFile(curDot, targetDot) {
		cleanup()
		return nil, "", nil, nil, errors.New("resolved scope root inode does not match target --repo")
	}
	return cur, strings.Join(canonSegs, "/"), ancestors, cleanup, nil
}

func gitlinkHitsScopeInode(workRoot *os.Root, gitlinkRelSlash string, scopeAncestors []os.FileInfo) bool {
	if len(scopeAncestors) == 0 {
		return true
	}
	scopeRootDot := scopeAncestors[len(scopeAncestors)-1]

	parts := strings.Split(strings.Trim(gitlinkRelSlash, "/"), "/")
	if len(parts) == 0 || (len(parts) == 1 && parts[0] == "") {
		return false
	}
	if workDot, werr := workRoot.Stat("."); werr != nil {
		return true
	} else if os.SameFile(workDot, scopeRootDot) {
		return true
	}

	cur := workRoot
	var opened []*os.Root
	defer func() {
		for i := len(opened) - 1; i >= 0; i-- {
			_ = opened[i].Close()
		}
	}()
	for i := 0; i < len(parts)-1; i++ {
		seg := parts[i]
		if seg == "" || seg == "." || seg == ".." {
			return true
		}
		next, err := openSubRootNoSymlink(cur, seg)
		if err != nil {
			if os.IsNotExist(err) {
				return false
			}
			return true
		}
		opened = append(opened, next)
		ndot, serr := next.Stat(".")
		if serr != nil {
			return true
		}
		// If any intermediate ancestor of the gitlink equals scopeRootDot, the gitlink lies inside scopeRoot.
		if os.SameFile(ndot, scopeRootDot) {
			return true
		}
		cur = next
	}
	leaf := parts[len(parts)-1]
	if leaf == "" || leaf == "." || leaf == ".." {
		return true
	}
	lst, err := cur.Lstat(leaf)
	if err != nil {
		if os.IsNotExist(err) {
			return false
		}
		return true
	}
	if lst.Mode()&os.ModeSymlink != 0 {
		return true
	}
	// If gitlinkLeaf matches scopeRootDot or any ancestor in scopeAncestors, scopeRoot equals or lies inside gitlink.
	for _, anc := range scopeAncestors {
		if os.SameFile(lst, anc) {
			return true
		}
	}
	return false
}

// inspectPreflightGitPureGo inspects Git HEAD and dirty status in-process via kernel-FD-anchored
// os.Root handles, never invoking any external git subprocess, never opening .git/config or hooks,
// and never touching system temp paths or creating any temporary directories.
func inspectPreflightGitPureGo(absRepo string) (string, bool) {
	realRepo, rerr := filepath.EvalSymlinks(absRepo)
	if rerr != nil {
		return "", true
	}
	targetRoot, err := openDirRootNoSymlink(realRepo)
	if err != nil {
		return "", true
	}
	targetDot, derr := targetRoot.Stat(".")
	_ = targetRoot.Close()
	if derr != nil {
		return "", true
	}

	workTree, _, ok := findPreflightGitWorkTree(realRepo)
	if !ok {
		return "", true
	}
	workRoot, err := openDirRootNoSymlink(workTree)
	if err != nil {
		return "", true
	}
	defer func() { _ = workRoot.Close() }()

	gitRoot, err := openSubRootNoSymlink(workRoot, ".git")
	if err != nil {
		return "", true
	}
	defer func() { _ = gitRoot.Close() }()

	if _, err := gitRoot.Lstat("reftable"); err == nil {
		return "", true
	}
	if _, err := gitRoot.Lstat("commondir"); err == nil {
		return "", true
	}

	headSHA, ok := resolvePureGoHeadSHA(gitRoot)
	if !ok {
		return "", true
	}
	headRaw, err := decodeGitHex20(headSHA)
	if err != nil {
		return "", true
	}

	objRoot, err := openSubRootNoSymlink(gitRoot, "objects")
	if err != nil {
		return "", true
	}
	defer func() { _ = objRoot.Close() }()

	store := newPureGoGitStore(objRoot)
	defer store.close()

	commitType, commitBody, err := store.readObject(headRaw, 0)
	if err != nil || commitType != "commit" {
		return "", true
	}
	var rootTreeHex string
	sc := bufio.NewScanner(bytes.NewReader(commitBody))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "tree ") {
			rootTreeHex = strings.TrimSpace(strings.TrimPrefix(line, "tree "))
			break
		}
	}
	rootTreeSHA, err := decodeGitHex20(rootTreeHex)
	if err != nil {
		return "", true
	}

	relSub, rerr := filepath.Rel(workTree, realRepo)
	if rerr != nil || relSub == ".." || strings.HasPrefix(relSub, ".."+string(filepath.Separator)) {
		return headSHA, true
	}
	rawRelSlash := strings.TrimSuffix(filepath.ToSlash(relSub), "/")
	if rawRelSlash == "" {
		rawRelSlash = "."
	}

	scopeRoot, canonRel, scopeAncestors, cleanupScope, serr := resolveWorkTreeScopeRoots(workRoot, rawRelSlash, targetDot)
	if serr != nil {
		return headSHA, true
	}
	defer cleanupScope()

	isRepoRoot := canonRel == "."
	underScopeRoot := len(scopeAncestors) == 1

	headEntries := make(map[string]gitTreeEntry)
	if err := expandHeadTreeScope(store, rootTreeSHA, workRoot, underScopeRoot, "", 0, scopeAncestors, headEntries); err != nil {
		return headSHA, true
	}

	indexEntries, err := readIndexEntriesPureGo(gitRoot, workRoot, scopeAncestors)
	if err != nil {
		return headSHA, true
	}
	if len(headEntries) != len(indexEntries) {
		return headSHA, true
	}
	for k, he := range headEntries {
		ie, exists := indexEntries[k]
		if !exists || ie.mode != he.mode || ie.sha != he.sha {
			return headSHA, true
		}
	}

	seen := make(map[string]struct{}, len(indexEntries))
	if !walkWorkTreeClean(scopeRoot, "", isRepoRoot, 0, indexEntries, seen) {
		return headSHA, true
	}
	if len(seen) != len(indexEntries) {
		return headSHA, true
	}
	return headSHA, false
}

func findEnclosingGitWorkTreesForBoundary(absRepo string) ([]string, error) {
	cur := filepath.Clean(absRepo)
	var workTrees []string
	for {
		dotGit := filepath.Join(cur, ".git")
		st, err := os.Lstat(dotGit)
		if err == nil {
			if st.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("发现符号链接 .git 边界 (%s)，拒绝不确定的写入位置", dotGit)
			}
			if st.IsDir() || st.Mode().IsRegular() {
				workTrees = append(workTrees, cur)
			} else {
				return nil, fmt.Errorf("发现异常类型 .git 条目 (%s)，拒绝不确定的写入位置", dotGit)
			}
		} else if !os.IsNotExist(err) {
			return nil, fmt.Errorf("检查 .git 边界失败 (%s): %w", dotGit, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return workTrees, nil
}

// ensureOutPathOutsideRepo prevents preflight --out from writing inside the audited directory
// OR any enclosing Git worktree (including linked worktrees with a regular .git file and nested
// repositories), rejecting ambiguous/symlink .git boundaries fail-closed and enforcing kernel
// inode identity across symlink aliases and case-insensitive volumes (e.g. macOS APFS).
func ensureOutPathOutsideRepo(repoDir, absOut string) (os.FileInfo, error) {
	repoLstat, err := checkOutPathOutsideSingleRoot(repoDir, absOut)
	if err != nil {
		return nil, err
	}
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, err
	}
	realRepo, rerr := filepath.EvalSymlinks(absRepo)
	if rerr != nil {
		return nil, rerr
	}
	workTrees, werr := findEnclosingGitWorkTreesForBoundary(realRepo)
	if werr != nil {
		return nil, fmt.Errorf("无法确认外层 Git 工作树边界，已按 Fail-Closed 拒绝 --out: %w", werr)
	}
	var outerLstat os.FileInfo
	for _, wt := range workTrees {
		wtLstat, cerr := checkOutPathOutsideSingleRoot(wt, absOut)
		if cerr != nil {
			return nil, cerr
		}
		if wtLstat != nil {
			outerLstat = wtLstat
		}
	}
	if outerLstat != nil {
		return outerLstat, nil
	}
	return repoLstat, nil
}

func checkOutPathOutsideSingleRoot(repoDir, absOut string) (os.FileInfo, error) {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return nil, err
	}
	repoLstat, err := os.Lstat(absRepo)
	if err != nil {
		return nil, err
	}
	if repoLstat.Mode()&os.ModeSymlink != 0 || !repoLstat.IsDir() {
		return nil, fmt.Errorf("目标仓库根目录无效（Fail-Closed）: %s", absRepo)
	}

	normRepo := normalizeDarwinOutRootAlias(absRepo)
	normOut := normalizeDarwinOutRootAlias(absOut)
	if isWithinRoot(normRepo, normOut) {
		return nil, fmt.Errorf("--out 输出路径不得位于被测仓库目录内（rc preflight 对被测仓库严格只读）: %s", absOut)
	}
	realRepo, rerr := filepath.EvalSymlinks(absRepo)
	if rerr == nil {
		realRepo = normalizeDarwinOutRootAlias(realRepo)
		if isWithinRoot(realRepo, normOut) {
			return nil, fmt.Errorf("--out 输出路径不得位于被测仓库目录内（rc preflight 对被测仓库严格只读）: %s", absOut)
		}
	}

	// Walk every ancestor from absOut to root and compare kernel directory identity (dev+ino via os.SameFile).
	cur := normOut
	for {
		if st, serr := os.Stat(cur); serr == nil && os.SameFile(repoLstat, st) {
			return nil, fmt.Errorf("--out 输出路径不得位于被测仓库目录内（按目录 inode 身份拦截）: %s", absOut)
		}
		if lst, lerr := os.Lstat(cur); lerr == nil && os.SameFile(repoLstat, lst) {
			return nil, fmt.Errorf("--out 输出路径不得位于被测仓库目录内（按目录 inode 身份拦截）: %s", absOut)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}

	if rerr == nil {
		cur = absOut
		var tail []string
		for {
			if realAnc, aerr := filepath.EvalSymlinks(cur); aerr == nil {
				normAnc := normalizeDarwinOutRootAlias(realAnc)
				anc := normAnc
				for {
					if st, serr := os.Stat(anc); serr == nil && os.SameFile(repoLstat, st) {
						return nil, fmt.Errorf("--out 输出路径不得位于被测仓库目录内（按真实祖先 inode 身份拦截）: %s", absOut)
					}
					if lst, lerr := os.Lstat(anc); lerr == nil && os.SameFile(repoLstat, lst) {
						return nil, fmt.Errorf("--out 输出路径不得位于被测仓库目录内（按真实祖先 inode 身份拦截）: %s", absOut)
					}
					ap := filepath.Dir(anc)
					if ap == anc {
						break
					}
					anc = ap
				}
				candidate := normAnc
				for i := len(tail) - 1; i >= 0; i-- {
					candidate = filepath.Join(candidate, tail[i])
				}
				if isWithinRoot(realRepo, candidate) {
					return nil, fmt.Errorf("--out 输出路径不得位于被测仓库目录内（rc preflight 对被测仓库严格只读）: %s", absOut)
				}
				break
			}
			parent := filepath.Dir(cur)
			if parent == cur {
				break
			}
			tail = append(tail, filepath.Base(cur))
			cur = parent
		}
	}
	return repoLstat, nil
}

func normalizeDarwinOutRootAlias(absPath string) string {
	clean := filepath.Clean(absPath)
	if runtime.GOOS != "darwin" {
		return clean
	}
	for _, alias := range []string{"/tmp", "/var", "/etc"} {
		if clean == alias {
			return "/private" + alias
		}
		if strings.HasPrefix(clean, alias+"/") {
			return "/private" + clean
		}
	}
	return clean
}

// writeFileAnchoredNoSymlink walks each parent segment with Lstat + os.Root.OpenRoot + SameFile,
// anchoring a kernel directory FD to prevent symlink-swap TOCTOU during Mkdir/Create/Rename,
// and verifying none of the traversed directories match forbiddenDir via kernel inode identity.
func writeFileAnchoredNoSymlink(absPath string, forbiddenDir os.FileInfo, data []byte, perm os.FileMode) error {
	normPath := normalizeDarwinOutRootAlias(absPath)
	base := filepath.Base(normPath)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return fmt.Errorf("无效输出文件名: %s", absPath)
	}

	parentDir := filepath.Dir(normPath)
	vol := filepath.VolumeName(parentDir)
	volRoot := vol + string(filepath.Separator)
	if !strings.HasPrefix(parentDir, volRoot) {
		return fmt.Errorf("输出路径必须为绝对路径: %s", absPath)
	}

	curRoot, err := os.OpenRoot(volRoot)
	if err != nil {
		return err
	}
	defer func() {
		if curRoot != nil {
			_ = curRoot.Close()
		}
	}()

	if forbiddenDir != nil {
		if rootDot, serr := curRoot.Stat("."); serr == nil && os.SameFile(forbiddenDir, rootDot) {
			return fmt.Errorf("--out 输出路径不得位于被测仓库目录内（内核目录身份拦截）: %s", absPath)
		}
	}

	relParent := strings.TrimPrefix(parentDir, volRoot)
	for _, seg := range strings.Split(relParent, string(filepath.Separator)) {
		if seg == "" || seg == "." {
			continue
		}
		fi, err := curRoot.Lstat(seg)
		if err != nil {
			if !os.IsNotExist(err) {
				return err
			}
			if mkErr := curRoot.Mkdir(seg, 0o755); mkErr != nil && !os.IsExist(mkErr) {
				return mkErr
			}
			fi, err = curRoot.Lstat(seg)
			if err != nil {
				return err
			}
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("输出路径经过符号链接，已按安全红线拦截: %s", seg)
		}
		if !fi.IsDir() {
			return fmt.Errorf("输出祖先路径不是目录: %s", seg)
		}
		nextRoot, err := curRoot.OpenRoot(seg)
		if err != nil {
			return err
		}
		dotInfo, err := nextRoot.Stat(".")
		if err != nil || !os.SameFile(fi, dotInfo) {
			_ = nextRoot.Close()
			if err != nil {
				return err
			}
			return fmt.Errorf("输出目录在核验期间被替换为符号链接或非原目录（TOCTOU 拦截）: %s", seg)
		}
		if forbiddenDir != nil && os.SameFile(forbiddenDir, dotInfo) {
			_ = nextRoot.Close()
			return fmt.Errorf("--out 输出路径不得位于被测仓库目录内（内核目录身份拦截）: %s", absPath)
		}
		_ = curRoot.Close()
		curRoot = nextRoot
	}

	if st, err := curRoot.Lstat(base); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝覆盖符号链接目标文件: %s", base)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}

	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmpName := ".redcrag-tmp-" + hex.EncodeToString(rnd[:])
	f, err := curRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = curRoot.Remove(tmpName)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}

	if st, err := curRoot.Lstat(base); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("拒绝覆盖符号链接目标文件: %s", base)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}

	if err := curRoot.Rename(tmpName, base); err != nil {
		return err
	}
	cleanupTmp = false
	return nil
}

func readRegularNoFollowLimited(path string, lstatInfo os.FileInfo, maxBytes int64) ([]byte, error) {
	f, err := openRegularFileNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || !os.SameFile(lstatInfo, st) || st.Size() > maxBytes {
		return nil, errors.New("file changed during read, is oversized, or non-regular")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("file exceeds preflight size limit")
	}
	return data, nil
}

func isPreflightTextCandidate(rel string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	switch ext {
	case ".go", ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".sh", ".bash", ".zsh", ".ps1",
		".json", ".yaml", ".yml", ".toml", ".md", ".txt", ".html", ".css", ".mod":
		return true
	}
	base := strings.ToLower(filepath.Base(rel))
	return base == "makefile" || base == "dockerfile" || base == "license"
}

func isPreflightTestFile(rel string) bool {
	low := strings.ToLower(rel)
	base := filepath.Base(low)
	if strings.HasPrefix(low, "tests/") || strings.HasPrefix(low, "test/") || strings.Contains(low, "/tests/") ||
		strings.Contains(low, "/test/") || strings.Contains(low, "__tests__/") {
		return isPreflightCodeFile(rel)
	}
	return strings.HasSuffix(base, "_test.go") ||
		strings.HasPrefix(base, "test_") ||
		strings.HasSuffix(base, "_test.py") ||
		strings.HasSuffix(base, ".test.js") ||
		strings.HasSuffix(base, ".spec.js") ||
		strings.HasSuffix(base, ".test.ts") ||
		strings.HasSuffix(base, ".spec.ts")
}

func isPreflightCIFile(rel string) bool {
	low := strings.ToLower(rel)
	return strings.HasPrefix(low, ".github/workflows/") && (strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml"))
}

func isPreflightDocFile(rel string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	return ext == ".md" || ext == ".txt"
}

func isRootReadme(rel string) bool {
	return strings.EqualFold(rel, "README.md") || strings.EqualFold(rel, "README.zh-CN.md")
}

func isPreflightInstallScriptOrManifest(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	switch base {
	case "package.json", "setup.py", "pyproject.toml", "makefile", "install.sh", "install.ps1":
		return true
	}
	return strings.HasSuffix(base, ".sh") || strings.HasSuffix(base, ".ps1")
}

func isPreflightCodeFile(rel string) bool {
	ext := strings.ToLower(filepath.Ext(rel))
	switch ext {
	case ".go", ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".sh", ".ps1":
		return true
	}
	return false
}

func isSelfInstallDocLine(rel, ln string) bool {
	if strings.HasSuffix(strings.ToLower(rel), ".md") && strings.Contains(ln, "github.com/joy7758/redcrag") {
		return true
	}
	return false
}

func isScannerDefinitionLine(ln string) bool {
	trim := strings.TrimSpace(ln)
	return strings.Contains(trim, "regexp.MustCompile(") ||
		strings.Contains(trim, "re.compile(") ||
		strings.HasPrefix(trim, "[RC-") ||
		strings.HasPrefix(trim, "r\"") ||
		strings.HasPrefix(trim, "r'|") ||
		strings.HasPrefix(trim, "r\"|")
}

func isPureLineComment(ln string) bool {
	trim := strings.TrimSpace(ln)
	return strings.HasPrefix(trim, "//") || strings.HasPrefix(trim, "#")
}

func hasRealSecretLiteral(ln string) bool {
	upper := strings.ToUpper(ln)
	for _, safe := range []string{"EXAMPLE", "DUMMY", "REDACTED", "00000000", "XXXXXXXX"} {
		if strings.Contains(upper, safe) {
			return false
		}
	}
	return rePrivateKey.MatchString(ln) ||
		reSkToken.MatchString(ln) ||
		reGitHubPAT.MatchString(ln) ||
		reAWSKey.MatchString(ln) ||
		reSlackToken.MatchString(ln) ||
		reGoogleAPIKey.MatchString(ln)
}

func stripQuotedStringsForSkipScan(ln, rel string) string {
	ext := strings.ToLower(filepath.Ext(rel))
	if ext != ".go" && ext != ".py" {
		return ln
	}
	var out strings.Builder
	var quote byte
	escaped := false
	for i := 0; i < len(ln); i++ {
		c := ln[i]
		if quote == 0 {
			if c == '"' || c == '\'' || c == '`' {
				quote = c
				out.WriteByte(c)
				continue
			}
			out.WriteByte(c)
			continue
		}
		if quote != '`' && c == '\\' && !escaped {
			escaped = true
			continue
		}
		if c == quote && !escaped {
			out.WriteByte(c)
			quote = 0
			continue
		}
		escaped = false
	}
	return out.String()
}

func inspectPackageJSONHooks(rel, content string) []PreflightFinding {
	var doc struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(content), &doc); err != nil || len(doc.Scripts) == 0 {
		return nil
	}
	var out []PreflightFinding
	for _, hook := range []string{"preinstall", "install", "postinstall", "prepare"} {
		cmd, ok := doc.Scripts[hook]
		if !ok || strings.TrimSpace(cmd) == "" {
			continue
		}
		sev := "MEDIUM"
		detail := fmt.Sprintf("npm lifecycle hook '%s' declared: %s", hook, cmd)
		if rePreflightPipeExec.MatchString(cmd) || strings.Contains(strings.ToLower(cmd), "http://") || strings.Contains(strings.ToLower(cmd), "https://") || rePreflightCredPath.MatchString(cmd) {
			sev = "HIGH"
		}
		out = append(out, PreflightFinding{
			RuleID:   "PF-SEC-NPM-HOOK",
			Severity: sev,
			File:     rel,
			Detail:   detail,
		})
	}
	return out
}

func FormatPreflightText(rep *PreflightReport) string {
	var b strings.Builder
	fmt.Fprintf(&b, "红岩实测 RedCrag · 本地自测预检单 (%s)\n", rep.SchemaVersion)
	fmt.Fprintf(&b, "项目: %s | Profile: %s | 协议: %s\n", rep.RepoName, rep.Profile, rep.ProtocolVersion)
	shaShow := rep.ShortSHA
	if rep.HeadCommitSHA != "" {
		shaShow = rep.HeadCommitSHA
	}
	fmt.Fprintf(&b, "提交: %s | 工作区未提交改动: %t | 已扫文件: %d\n", shaShow, rep.WorkingTreeDirty, rep.FilesScanned)
	fmt.Fprintf(&b, "官方星级: 未签发 (official_rating_issued=%t; 仅限独立复核后由红岩实测签发)\n\n", rep.OfficialRatingIssued)
	for i, d := range rep.Dimensions {
		fmt.Fprintf(&b, "[%d] %-20s  %-11s  %s\n", i+1, d.Name, d.Status, d.Summary)
		fmt.Fprintf(&b, "    范围: %s\n", d.Scope)
		for j, f := range d.Findings {
			if j >= 5 {
				fmt.Fprintf(&b, "    ... 其余 %d 条详见 --format json 输出\n", len(d.Findings)-5)
				break
			}
			if f.Line > 0 {
				fmt.Fprintf(&b, "    - [%s] %s:%d %s\n", f.RuleID, f.File, f.Line, f.Detail)
			} else {
				fmt.Fprintf(&b, "    - [%s] %s %s\n", f.RuleID, f.File, f.Detail)
			}
		}
	}
	if len(rep.OversizedFiles) > 0 {
		fmt.Fprintf(&b, "\n跳过超大文件 (>512 KB): %s\n", strings.Join(rep.OversizedFiles, ", "))
	}
	fmt.Fprintf(&b, "\n%s\n\n--- GitHub Issue 申请摘要（供提交 rating-request） ---\n%s\n", rep.Notice, rep.IssueSubmissionSummary)
	return b.String()
}
