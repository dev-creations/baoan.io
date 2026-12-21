package radar

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/dev-creations/baoan.io/internal/agentvault"
)

const (
	maxScannedFiles   = 10000
	maxGitHistoryOut  = 32 << 20 // 32 MiB
	remoteCloneTimout = 2 * time.Minute
)

var skippedDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".next":        true,
	"__pycache__":  true,
}

var urlCredRegex = regexp.MustCompile(`(https?://)([^/\s@]+)@`)

// RedactURLCredentials masks any embedded userinfo (e.g. PAT) in HTTP(S) URLs.
func RedactURLCredentials(s string) string {
	return urlCredRegex.ReplaceAllString(s, "${1}[REDACTED]@")
}

// ValidateBranch rejects Git flag injection and invalid ref characters in branch names.
func ValidateBranch(branch string) error {
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return nil
	}
	if strings.HasPrefix(branch, "-") || strings.HasPrefix(branch, "/") || strings.HasSuffix(branch, "/") || strings.HasSuffix(branch, ".lock") {
		return errors.New("invalid git branch name")
	}
	if strings.Contains(branch, "..") || strings.Contains(branch, "@{") || strings.ContainsAny(branch, " \t\r\n~^:?*[\\") {
		return errors.New("invalid git branch name")
	}
	for _, r := range branch {
		if r < 0x20 || r == 0x7f {
			return errors.New("invalid git branch name")
		}
	}
	return nil
}

// ValidateRepoURL ensures repoURL is a safe HTTP(S) URL without Git flag injection,
// and verifies the host against SSRF rules.
func ValidateRepoURL(ctx context.Context, rawURL string, allowPrivate bool) error {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil
	}
	if strings.HasPrefix(rawURL, "-") || strings.ContainsAny(rawURL, " \t\r\n") {
		return errors.New("invalid repository URL")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return errors.New("repo_url must be a valid https:// or http:// URL")
	}
	if err := agentvault.CheckHostSSRF(ctx, u.Hostname(), allowPrivate); err != nil {
		return fmt.Errorf("repo_url blocked: %w", err)
	}
	return nil
}

// sanitizedGitEnv returns a minimal environment for git subprocesses so server secrets
// (BAOAN_MASTER_KEY, BAOAN_DATABASE_URL, etc.) are never exposed to git child processes.
func sanitizedGitEnv(homeDir string) []string {
	pathVal := os.Getenv("PATH")
	if pathVal == "" {
		pathVal = "/usr/local/bin:/usr/bin:/bin"
	}
	return []string{
		"PATH=" + pathVal,
		"HOME=" + homeDir,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_ALLOW_PROTOCOL=https:http",
		"GIT_LFS_SKIP_SMUDGE=1",
	}
}

// ScanDirectory recursively walks a local folder and scans regular text files under 2 MiB.
// Symlinks and special files are strictly skipped to prevent symlink-based local file reads.
func (e *Engine) ScanDirectory(root string) ([]Match, int, error) {
	var all []Match
	filesScanned := 0
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if skippedDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		// Never follow symlinks or read non-regular files (FIFOs, devices, sockets)
		if !d.Type().IsRegular() {
			return nil
		}
		if filesScanned >= maxScannedFiles {
			return filepath.SkipAll
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > 2<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil || !utf8.Valid(b) || bytes.IndexByte(b, 0) >= 0 {
			return nil
		}
		filesScanned++
		rel, _ := filepath.Rel(root, path)
		if rel == "" {
			rel = path
		}
		matches := e.ScanText(string(b), filepath.ToSlash(rel), "", "")
		all = append(all, matches...)
		return nil
	})
	return all, filesScanned, err
}

// ScanGitHistory runs `git log -p` on a local git repository and inspects added lines across commits.
func (e *Engine) ScanGitHistory(ctx context.Context, repoDir string, maxCommits int) ([]Match, error) {
	if maxCommits <= 0 {
		maxCommits = 100
	}
	emptyHome, err := os.MkdirTemp("", "baoan-githome-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(emptyHome)

	cmd := exec.CommandContext(ctx, "git",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-C", repoDir,
		"log", "-p", "--no-color", "-n", itoa(maxCommits), "--pretty=format:BAOAN_COMMIT|%H|%an",
	)
	cmd.Env = sanitizedGitEnv(emptyHome)
	var outBuf limitedBuffer
	outBuf.max = maxGitHistoryOut
	cmd.Stdout = &outBuf
	if err := cmd.Run(); err != nil && outBuf.buf.Len() == 0 {
		return nil, err
	}

	var all []Match
	var curCommit, curAuthor, curFile string
	lineNum := 0

	scanner := bufio.NewScanner(bytes.NewReader(outBuf.buf.Bytes()))
	scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "BAOAN_COMMIT|") {
			parts := strings.SplitN(line, "|", 3)
			if len(parts) == 3 {
				curCommit = parts[1]
				curAuthor = parts[2]
			}
			continue
		}
		if strings.HasPrefix(line, "+++ b/") {
			curFile = strings.TrimPrefix(line, "+++ b/")
			lineNum = 0
			continue
		}
		if strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "+++") {
			lineNum++
			addedLine := line[1:]
			ms := e.ScanText(addedLine, curFile, curCommit, curAuthor)
			for i := range ms {
				ms[i].LineNumber = lineNum
			}
			all = append(all, ms...)
		}
	}
	return all, nil
}

// ScanRemoteRepo shallow-clones a validated HTTP(S) Git repository into an isolated temp dir
// with stripped environment variables and disabled symlinks/hooks/LFS/submodules, then scans it.
func (e *Engine) ScanRemoteRepo(ctx context.Context, repoURL, branch string, allowPrivate bool) ([]Match, error) {
	return e.ScanRemoteRepoWithAuth(ctx, repoURL, branch, "", "", allowPrivate)
}

// ScanRemoteRepoWithAuth clones and scans a public or private HTTP(S) Git repository.
// When accessToken is provided, credentials are passed exclusively via GIT_CONFIG_* environment
// variables (never CLI arguments or on-disk .git/config) and scrubbed from any error output.
func (e *Engine) ScanRemoteRepoWithAuth(ctx context.Context, repoURL, branch, provider, accessToken string, allowPrivate bool) ([]Match, error) {
	repoURL = strings.TrimSpace(repoURL)
	branch = strings.TrimSpace(branch)
	accessToken = strings.TrimSpace(accessToken)
	if repoURL == "" {
		return nil, errors.New("repo_url is required")
	}
	if err := ValidateBranch(branch); err != nil {
		return nil, err
	}

	cloneCtx, cancel := context.WithTimeout(ctx, remoteCloneTimout)
	defer cancel()

	if err := ValidateRepoURL(cloneCtx, repoURL, allowPrivate); err != nil {
		return nil, err
	}

	if _, err := exec.LookPath("git"); err != nil {
		return nil, errors.New("git is not installed in this container; configure BAOAN_SANDBOX_DRIVER=sidecar (with baoan-scanner) or BAOAN_SANDBOX_DRIVER=kubernetes to scan remote repositories")
	}

	tmpDir, err := os.MkdirTemp("", "baoan-radar-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	emptyHome, err := os.MkdirTemp("", "baoan-githome-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(emptyHome)

	args := []string{
		"-c", "core.symlinks=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.fsmonitor=false",
		"-c", "protocol.file.allow=never",
		"-c", "protocol.ext.allow=never",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"clone", "--depth", "50", "--single-branch", "--no-recurse-submodules",
	}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	args = append(args, "--", repoURL, tmpDir)

	cmd := exec.CommandContext(cloneCtx, "git", args...)
	env := sanitizedGitEnv(emptyHome)
	var basicCred string
	if accessToken != "" {
		user := "oauth2"
		if strings.EqualFold(strings.TrimSpace(provider), "github") {
			user = "x-access-token"
		}
		basicCred = base64.StdEncoding.EncodeToString([]byte(user + ":" + accessToken))
		env = append(env,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraheader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+basicCred,
		)
	}
	cmd.Env = env
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := RedactURLCredentials(strings.TrimSpace(string(out)))
		if accessToken != "" {
			msg = strings.ReplaceAll(msg, accessToken, "[REDACTED]")
		}
		if basicCred != "" {
			msg = strings.ReplaceAll(msg, basicCred, "[REDACTED]")
		}
		return nil, &gitError{msg: msg, err: err}
	}

	dirMatches, _, err := e.ScanDirectory(tmpDir)
	if err != nil {
		return nil, err
	}
	histMatches, _ := e.ScanGitHistory(cloneCtx, tmpDir, 50)

	seen := map[string]bool{}
	combined := make([]Match, 0, len(dirMatches)+len(histMatches))
	for _, m := range append(dirMatches, histMatches...) {
		if seen[m.Fingerprint] {
			continue
		}
		seen[m.Fingerprint] = true
		combined = append(combined, m)
	}
	return combined, nil
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem <= 0 {
		return len(p), nil
	}
	if len(p) > rem {
		l.buf.Write(p[:rem])
		return len(p), nil
	}
	return l.buf.Write(p)
}

type gitError struct {
	msg string
	err error
}

func (g *gitError) Error() string {
	if g.msg != "" {
		return "git clone failed: " + g.msg
	}
	return g.err.Error()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
