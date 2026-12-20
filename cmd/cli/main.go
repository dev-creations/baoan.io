package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/spf13/cobra"
)

var (
	flagURL   string
	flagToken string
)

func main() {
	root := &cobra.Command{
		Use:   "baoan",
		Short: "Baoan (baoan.io) — Self-Hosted Open-Source Secret Manager, Unlimited Syncs, Agent Vault & Radar CLI",
	}

	root.PersistentFlags().StringVar(&flagURL, "url", envOr("BAOAN_URL", "http://localhost:8080"), "Baoan server URL")
	root.PersistentFlags().StringVar(&flagToken, "token", os.Getenv("BAOAN_TOKEN"), "Baoan service or session token")

	root.AddCommand(
		cmdPull(),
		cmdPush(),
		cmdRun(),
		cmdSync(),
		cmdScan(),
		cmdAgent(),
	)

	if err := root.Execute(); err != nil {
		os.Exit(1)
	}
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func apiReq(method, path string, body any) ([]byte, int, error) {
	base := strings.TrimRight(flagURL, "/")
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, base+path, r)
	if err != nil {
		return nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if flagToken != "" {
		req.Header.Set("Authorization", "Bearer "+flagToken)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		return out, resp.StatusCode, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, resp.StatusCode, nil
}

func cmdPull() *cobra.Command {
	var project, env, folder, format, outFile string
	c := &cobra.Command{
		Use:   "pull",
		Short: "Export secrets from Baoan in dotenv, json, or yaml format",
		RunE: func(cmd *cobra.Command, args []string) error {
			q := url.Values{}
			q.Set("env", env)
			q.Set("folder", folder)
			q.Set("format", format)
			b, _, err := apiReq(http.MethodGet, fmt.Sprintf("/api/v1/projects/%s/secrets/export?%s", url.PathEscape(project), q.Encode()), nil)
			if err != nil {
				return err
			}
			if outFile != "" {
				if err := os.WriteFile(outFile, b, 0o600); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "Wrote secrets to %s\n", outFile)
				return nil
			}
			fmt.Print(string(b))
			return nil
		},
	}
	c.Flags().StringVarP(&project, "project", "p", "", "Project slug or ID (required)")
	c.Flags().StringVarP(&env, "env", "e", "development", "Environment slug")
	c.Flags().StringVar(&folder, "folder", "*", "Folder path")
	c.Flags().StringVarP(&format, "format", "f", "dotenv", "Export format (dotenv|json|yaml)")
	c.Flags().StringVarP(&outFile, "out", "o", "", "Optional output file path")
	_ = c.MarkFlagRequired("project")
	return c
}

func cmdPush() *cobra.Command {
	var project, env, folder, file, format string
	c := &cobra.Command{
		Use:   "push",
		Short: "Bulk import secrets from a .env, JSON, or Infisical export file",
		RunE: func(cmd *cobra.Command, args []string) error {
			raw, err := os.ReadFile(file)
			if err != nil {
				return err
			}
			b, _, err := apiReq(http.MethodPost, fmt.Sprintf("/api/v1/projects/%s/secrets/import", url.PathEscape(project)), map[string]any{
				"env":         env,
				"folder_path": folder,
				"format":      format,
				"content":     string(raw),
			})
			if err != nil {
				return err
			}
			fmt.Println(string(b))
			return nil
		},
	}
	c.Flags().StringVarP(&project, "project", "p", "", "Project slug or ID (required)")
	c.Flags().StringVarP(&env, "env", "e", "development", "Environment slug")
	c.Flags().StringVar(&folder, "folder", "/", "Folder path")
	c.Flags().StringVarP(&file, "file", "f", ".env", "Path to .env or JSON file")
	c.Flags().StringVar(&format, "format", "auto", "Format (auto|dotenv|json|infisical)")
	_ = c.MarkFlagRequired("project")
	return c
}

func cmdRun() *cobra.Command {
	var project, env, folder string
	c := &cobra.Command{
		Use:   "run -- <command> [args...]",
		Short: "Inject decrypted secrets into a child process without writing .env files to disk",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			q := url.Values{}
			q.Set("env", env)
			q.Set("folder", folder)
			q.Set("format", "json")
			b, _, err := apiReq(http.MethodGet, fmt.Sprintf("/api/v1/projects/%s/secrets/export?%s", url.PathEscape(project), q.Encode()), nil)
			if err != nil {
				return err
			}
			secrets := map[string]string{}
			if err := json.Unmarshal(b, &secrets); err != nil {
				return err
			}
			childEnv := os.Environ()
			for k, v := range secrets {
				childEnv = append(childEnv, k+"="+v)
			}
			child := exec.Command(args[0], args[1:]...)
			child.Env = childEnv
			child.Stdin = os.Stdin
			child.Stdout = os.Stdout
			child.Stderr = os.Stderr
			return child.Run()
		},
	}
	c.Flags().StringVarP(&project, "project", "p", "", "Project slug or ID (required)")
	c.Flags().StringVarP(&env, "env", "e", "development", "Environment slug")
	c.Flags().StringVar(&folder, "folder", "*", "Folder path")
	_ = c.MarkFlagRequired("project")
	return c
}

func cmdSync() *cobra.Command {
	syncCmd := &cobra.Command{Use: "sync", Short: "Manage and trigger unlimited secret syncs"}
	var project string
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List syncs for a project",
		RunE: func(cmd *cobra.Command, args []string) error {
			b, _, err := apiReq(http.MethodGet, fmt.Sprintf("/api/v1/projects/%s/syncs", url.PathEscape(project)), nil)
			if err != nil {
				return err
			}
			fmt.Println(string(b))
			return nil
		},
	}
	listCmd.Flags().StringVarP(&project, "project", "p", "", "Project slug or ID")
	_ = listCmd.MarkFlagRequired("project")

	var runProject string
	runCmd := &cobra.Command{
		Use:   "run <sync-id>",
		Short: "Execute a secret sync immediately",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			b, _, err := apiReq(http.MethodPost, fmt.Sprintf("/api/v1/projects/%s/syncs/%s/run", url.PathEscape(runProject), url.PathEscape(args[0])), nil)
			if err != nil {
				return err
			}
			fmt.Println(string(b))
			return nil
		},
	}
	runCmd.Flags().StringVarP(&runProject, "project", "p", "", "Project slug or ID")
	_ = runCmd.MarkFlagRequired("project")

	syncCmd.AddCommand(listCmd, runCmd)
	return syncCmd
}

func cmdScan() *cobra.Command {
	var scanGit, failOnFindings, report bool
	var project string
	c := &cobra.Command{
		Use:   "scan [directory]",
		Short: "Scan local files or Git history for leaked secrets (Radar CLI / CI)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			dir := "."
			if len(args) == 1 {
				dir = args[0]
			}
			eng := radar.NewEngine(nil)
			matches, files, err := eng.ScanDirectory(dir)
			if err != nil {
				return err
			}
			if scanGit {
				hist, err := eng.ScanGitHistory(context.Background(), dir, 100)
				if err == nil {
					seen := map[string]bool{}
					for _, m := range matches {
						seen[m.Fingerprint] = true
					}
					for _, m := range hist {
						if !seen[m.Fingerprint] {
							seen[m.Fingerprint] = true
							matches = append(matches, m)
						}
					}
				}
			}

			fmt.Printf("Baoan Radar scanned %d files — found %d potential secret leak(s)\n", files, len(matches))
			for _, m := range matches {
				fmt.Printf("  [%s] %s (%s:%d) preview=%s\n", strings.ToUpper(m.Severity), m.RuleID, m.FilePath, m.LineNumber, m.MatchPreviewRedacted)
			}

			if report && project != "" && len(matches) > 0 {
				if _, _, err := apiReq(http.MethodPost, fmt.Sprintf("/api/v1/projects/%s/radar/findings/report", url.PathEscape(project)), map[string]any{"matches": matches}); err != nil {
					fmt.Fprintf(os.Stderr, "Warning: failed to report findings to server: %v\n", err)
				} else {
					fmt.Printf("Reported %d finding(s) to Baoan server (project=%s)\n", len(matches), project)
				}
			}

			if failOnFindings && len(matches) > 0 {
				return fmt.Errorf("detected %d leaked secret(s)", len(matches))
			}
			return nil
		},
	}
	c.Flags().BoolVar(&scanGit, "git", false, "Also scan git commit history")
	c.Flags().BoolVar(&failOnFindings, "fail-on-findings", false, "Exit non-zero if any secret leaks are found (for CI/pre-commit)")
	c.Flags().BoolVar(&report, "report", false, "Upload findings to Baoan server")
	c.Flags().StringVarP(&project, "project", "p", "", "Project slug or ID when using --report")
	return c
}

func cmdAgent() *cobra.Command {
	agentCmd := &cobra.Command{Use: "agent", Short: "Zero-Credential Agent Vault helpers"}

	var sessionToken, proxyHost string
	execCmd := &cobra.Command{
		Use:   "exec -- <agent-command> [args...]",
		Short: "Run any AI agent or CLI routed through Baoan Agent Vault Proxy with automatic CA trust",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if sessionToken == "" {
				sessionToken = os.Getenv("BAOAN_AGENT_SESSION")
			}
			if sessionToken == "" {
				return fmt.Errorf("--session or BAOAN_AGENT_SESSION is required")
			}

			// Download Baoan Agent Vault Root CA into a private ephemeral temp file
			caURL := strings.TrimRight(flagURL, "/") + "/api/v1/agent/ca.crt"
			caClient := &http.Client{Timeout: 15 * time.Second}
			resp, err := caClient.Get(caURL) //nolint:gosec
			if err != nil {
				return fmt.Errorf("download Baoan Agent CA from %s: %w", caURL, err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return fmt.Errorf("download Baoan Agent CA returned HTTP %d", resp.StatusCode)
			}
			caBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			if err != nil {
				return fmt.Errorf("read Baoan Agent CA: %w", err)
			}
			block, _ := pem.Decode(caBytes)
			if block == nil || block.Type != "CERTIFICATE" {
				return fmt.Errorf("invalid PEM certificate returned from %s", caURL)
			}

			caFile, err := os.CreateTemp("", "baoan-agent-ca-*.crt")
			if err != nil {
				return err
			}
			caPath := caFile.Name()
			defer os.Remove(caPath)
			if err := caFile.Chmod(0o600); err != nil {
				_ = caFile.Close()
				return err
			}
			if _, err := caFile.Write(caBytes); err != nil {
				_ = caFile.Close()
				return err
			}
			if err := caFile.Close(); err != nil {
				return err
			}

			proxyURL := fmt.Sprintf("http://baoan:%s@%s", url.QueryEscape(sessionToken), proxyHost)
			childEnv := append(os.Environ(),
				"HTTP_PROXY="+proxyURL,
				"HTTPS_PROXY="+proxyURL,
				"http_proxy="+proxyURL,
				"https_proxy="+proxyURL,
				"SSL_CERT_FILE="+caPath,
				"NODE_EXTRA_CA_CERTS="+caPath,
				"REQUESTS_CA_BUNDLE="+caPath,
				"CURL_CA_BUNDLE="+caPath,
			)
			child := exec.Command(args[0], args[1:]...)
			child.Env = childEnv
			child.Stdin = os.Stdin
			child.Stdout = os.Stdout
			child.Stderr = os.Stderr
			return child.Run()
		},
	}
	execCmd.Flags().StringVarP(&sessionToken, "session", "s", "", "Baoan Agent Session token (bn_ag_...)")
	execCmd.Flags().StringVar(&proxyHost, "proxy", envOr("BAOAN_AGENT_PROXY", "localhost:8443"), "Agent Vault proxy host:port")

	agentCmd.AddCommand(execCmd)
	return agentCmd
}
