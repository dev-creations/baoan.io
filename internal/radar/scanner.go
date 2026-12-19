package radar

import (
	"bufio"
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf8"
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

// ScanDirectory recursively walks a local folder and scans all text files under 2 MiB.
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
	cmd := exec.CommandContext(ctx, "git", "-C", repoDir, "log", "-p", "--no-color", "-n", itoa(maxCommits), "--pretty=format:BAOAN_COMMIT|%H|%an")
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}

	var all []Match
	var curCommit, curAuthor, curFile string
	lineNum := 0

	scanner := bufio.NewScanner(bytes.NewReader(out))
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

// ScanRemoteRepo shallow-clones a public/token-authenticated Git repository into a temp dir and scans both working tree and recent commits.
func (e *Engine) ScanRemoteRepo(ctx context.Context, repoURL, branch string) ([]Match, error) {
	tmpDir, err := os.MkdirTemp("", "baoan-radar-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	args := []string{"clone", "--depth", "50"}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	args = append(args, repoURL, tmpDir)
	cmd := exec.CommandContext(ctx, "git", args...)
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, &gitError{msg: strings.TrimSpace(string(out)), err: err}
	}

	dirMatches, _, err := e.ScanDirectory(tmpDir)
	if err != nil {
		return nil, err
	}
	histMatches, _ := e.ScanGitHistory(ctx, tmpDir, 50)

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
