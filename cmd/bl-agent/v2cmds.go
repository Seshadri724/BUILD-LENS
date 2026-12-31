package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/buildlens/buildlens/pkg/diff"
	"github.com/buildlens/buildlens/pkg/hunt"
	"github.com/buildlens/buildlens/pkg/leastpriv"
	"github.com/buildlens/buildlens/pkg/receipt"
	"github.com/buildlens/buildlens/pkg/runschema"
)

func versionCmd(args []string) error {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "emit version metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *asJSON {
		payload := struct {
			Version        string `json:"version"`
			RulesetVersion string `json:"ruleset_version"`
			SchemaVersion  string `json:"schema_version"`
		}{
			Version:        Version,
			RulesetVersion: runschema.RulesetVersion,
			SchemaVersion:  runschema.SchemaVersion,
		}
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	fmt.Printf("bl-agent %s (ruleset %s, schema %s)\n", Version, runschema.RulesetVersion, runschema.SchemaVersion)
	return nil
}

func diffCmd(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	basePath := fs.String("base", "", "path to base BehaviorDigest JSON")
	headPath := fs.String("head", "", "path to head BehaviorDigest JSON")
	out := fs.String("out", "", "optional output path (\"-\" or empty for stdout)")
	format := fs.String("format", "markdown", "output format: markdown or json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *basePath == "" || *headPath == "" {
		return fmt.Errorf("both -base and -head are required")
	}
	if *format != "markdown" && *format != "json" {
		return fmt.Errorf("unknown format %q: want markdown or json", *format)
	}

	base, err := diff.LoadDigestFile(*basePath)
	if err != nil {
		return err
	}
	head, err := diff.LoadDigestFile(*headPath)
	if err != nil {
		return err
	}
	report := diff.Compare(base, head)

	var content string
	if *format == "json" {
		b, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			return err
		}
		content = string(b) + "\n"
	} else {
		content = diff.RenderMarkdown(report)
	}
	return writeOutput(*out, content)
}

func leastprivCmd(args []string) error {
	fs := flag.NewFlagSet("leastpriv", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "path to manifest JSON")
	out := fs.String("out", "", "optional markdown output path (\"-\" or empty for stdout)")
	sandboxOut := fs.String("sandbox-out", "", "optional sandbox policy JSON output path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" {
		return fmt.Errorf("-manifest is required")
	}
	m, err := loadManifest(*manifestPath)
	if err != nil {
		return err
	}
	report := leastpriv.Analyze(m.StepEnvs, m.Findings)
	if *sandboxOut != "" {
		policy := strings.TrimSpace(report.SandboxPolicy)
		if policy != "" {
			if err := os.WriteFile(*sandboxOut, []byte(policy+"\n"), 0o600); err != nil {
				return err
			}
		}
	}
	return writeOutput(*out, leastpriv.RenderMarkdown(report))
}

func receiptCmd(args []string) error {
	fs := flag.NewFlagSet("receipt", flag.ContinueOnError)
	manifestPath := fs.String("manifest", "", "path to manifest JSON")
	out := fs.String("out", "buildlens-receipt.json", "receipt JSON output path")
	subject := fs.String("subject", "", "comma-separated subject file paths (defaults to -manifest)")
	bypassed := fs.Bool("bypassed", false, "record enforcement_bypassed=true in receipt")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *manifestPath == "" {
		return fmt.Errorf("-manifest is required")
	}
	m, err := loadManifest(*manifestPath)
	if err != nil {
		return err
	}
	subjects := parseAllowHosts(*subject)
	if len(subjects) == 0 {
		subjects = []string{*manifestPath}
	}
	r, err := receipt.Build(m, subjects, receipt.Metadata{
		Repository:          os.Getenv("GITHUB_REPOSITORY"),
		CommitSHA:           os.Getenv("GITHUB_SHA"),
		RunID:               os.Getenv("GITHUB_RUN_ID"),
		EnforcementBypassed: *bypassed,
		GeneratedAt:         time.Now().UTC(),
	})
	if err != nil {
		return err
	}
	return receipt.WriteFile(*out, r)
}

func huntCmd(args []string) error {
	fs := flag.NewFlagSet("hunt", flag.ContinueOnError)
	in := fs.String("in", "", "comma-separated paths or directories of .jsonl/.jsonl.gz/.blenc captures")
	pkg := fs.String("pkg", "", "filter by package name")
	host := fs.String("host", "", "filter by destination host")
	tier := fs.String("tier", "", "filter by file tier")
	ruleFilter := fs.String("rule", "", "filter by rule ID")
	sinceStr := fs.String("since", "", "optional RFC3339 minimum timestamp")
	passphraseEnv := fs.String("passphrase-env", "BUILDLENS_ENCRYPT_KEY", "env var holding decryption passphrase for .blenc files")
	if err := fs.Parse(args); err != nil {
		return err
	}
	paths := parseAllowHosts(*in)
	if len(paths) == 0 {
		return fmt.Errorf("-in is required")
	}
	var since time.Time
	if *sinceStr != "" {
		parsed, err := time.Parse(time.RFC3339, *sinceStr)
		if err != nil {
			return fmt.Errorf("invalid -since %q: %w", *sinceStr, err)
		}
		since = parsed
	}
	var passphrase string
	if *passphraseEnv != "" {
		passphrase = os.Getenv(*passphraseEnv)
	}
	report, err := hunt.Run(paths, hunt.Query{
		Package:    *pkg,
		Host:       *host,
		FileTier:   *tier,
		Rule:       *ruleFilter,
		Since:      since,
		Passphrase: passphrase,
	})
	if err != nil {
		return err
	}
	fmt.Print(hunt.RenderText(report))
	return nil
}

func encryptCmd(args []string) error {
	fs := flag.NewFlagSet("encrypt", flag.ContinueOnError)
	in := fs.String("in", "", "input file path")
	out := fs.String("out", "", "encrypted output file path (.blenc)")
	passphraseEnv := fs.String("passphrase-env", "BUILDLENS_ENCRYPT_KEY", "env var holding encryption passphrase")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" || *out == "" {
		return fmt.Errorf("both -in and -out are required")
	}
	if *passphraseEnv == "" {
		return fmt.Errorf("-passphrase-env must not be empty")
	}
	passphrase := os.Getenv(*passphraseEnv)
	if passphrase == "" {
		return fmt.Errorf("env var %q is empty or unset", *passphraseEnv)
	}
	return hunt.EncryptFile(*in, *out, passphrase)
}

func loadManifest(path string) (runschema.Manifest, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return runschema.Manifest{}, err
	}
	var m runschema.Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return runschema.Manifest{}, err
	}
	return m, nil
}

func writeOutput(outPath, content string) error {
	if outPath == "" || outPath == "-" {
		fmt.Print(content)
		return nil
	}
	return os.WriteFile(outPath, []byte(content), 0o600)
}
