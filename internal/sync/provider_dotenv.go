package sync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dev-creations/baoan.io/internal/vault"
	"gopkg.in/yaml.v3"
)

// DotenvFileProvider writes atomic, sandboxed secret exports (.env / json / yaml) inside AllowedBaseDir.
type DotenvFileProvider struct {
	AllowedBaseDir string
}

func (p *DotenvFileProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "dotenv_file",
		Name:        "File Export",
		Description: "Write secrets atomically as .env, JSON, or YAML to a sandboxed directory inside /data/synced.",
		ConnectionFields: []FieldSpec{
			{Name: "base_dir", Label: "Base Directory (inside /data/synced)", Type: "text", Required: true, Placeholder: "/data/synced"},
		},
		TargetFields: []FieldSpec{
			{Name: "filename", Label: "File Name", Type: "text", Required: true, Placeholder: "app-prod.env"},
			{Name: "format", Label: "Format (dotenv | json | yaml)", Type: "text", Required: false, Placeholder: "dotenv"},
		},
		SupportsFetch: true,
	}
}

func (p *DotenvFileProvider) resolveBaseDir(cfg map[string]any) (string, error) {
	rawBase := strings.TrimSpace(strVal(cfg, "base_dir"))
	if rawBase == "" {
		return "", errors.New("base_dir is required")
	}
	if strings.TrimSpace(p.AllowedBaseDir) == "" {
		return "", errors.New("file export provider is disabled (no AllowedBaseDir configured)")
	}
	rootAbs, err := filepath.Abs(filepath.Clean(p.AllowedBaseDir))
	if err != nil {
		return "", fmt.Errorf("invalid allowed sync directory: %w", err)
	}

	projectRoot := rootAbs
	if projID := strings.TrimSpace(strVal(cfg, "_project_id")); projID != "" {
		safeProj := filepath.Base(projID)
		if safeProj == "." || safeProj == ".." || safeProj == "/" {
			return "", errors.New("invalid project scope")
		}
		projectRoot = filepath.Join(rootAbs, safeProj)
	}

	var candidate string
	if filepath.IsAbs(rawBase) {
		cleaned := filepath.Clean(rawBase)
		rel, relErr := filepath.Rel(rootAbs, cleaned)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return "", fmt.Errorf("base_dir %q must be inside %s", rawBase, rootAbs)
		}
		if rel == "." {
			candidate = projectRoot
		} else {
			candidate = filepath.Join(projectRoot, rel)
		}
	} else {
		candidate = filepath.Join(projectRoot, filepath.Clean(rawBase))
	}

	candAbs, err := filepath.Abs(candidate)
	if err != nil {
		return "", err
	}
	relToProj, err := filepath.Rel(projectRoot, candAbs)
	if err != nil || relToProj == ".." || strings.HasPrefix(relToProj, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("base_dir %q escapes project sync sandbox", rawBase)
	}

	if err := ensureNoSymlinkEscape(rootAbs, candAbs); err != nil {
		return "", err
	}
	return candAbs, nil
}

func ensureNoSymlinkEscape(rootAbs, targetAbs string) error {
	resolvedRoot := rootAbs
	if r, err := filepath.EvalSymlinks(rootAbs); err == nil {
		resolvedRoot = r
	}

	cur := targetAbs
	for {
		info, err := os.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return errors.New("symlinks are not permitted in file sync paths")
			}
			resolved, rerr := filepath.EvalSymlinks(cur)
			if rerr != nil {
				return rerr
			}
			rel, rerr := filepath.Rel(resolvedRoot, resolved)
			if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
				return errors.New("resolved path escapes sync sandbox")
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return nil
		}
		cur = parent
	}
}

func (p *DotenvFileProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	_, err := p.resolveBaseDir(cfg)
	return err
}

func (p *DotenvFileProvider) resolvePath(connCfg, targetCfg map[string]any) (string, error) {
	base, err := p.resolveBaseDir(connCfg)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(strVal(targetCfg, "filename"))
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return "", errors.New("valid filename without path separators is required")
	}
	full := filepath.Join(base, name)
	if info, err := os.Lstat(full); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("target file must not be a symlink")
	}
	return full, nil
}

func (p *DotenvFileProvider) FetchRemote(_ context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	path, err := p.resolvePath(connCfg, targetCfg)
	if err != nil {
		return nil, false, err
	}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return map[string]string{}, true, nil
	}
	if err != nil {
		return nil, false, err
	}
	format := strings.ToLower(strings.TrimSpace(strVal(targetCfg, "format")))
	if format == "yaml" || format == "yml" {
		m := map[string]string{}
		if err := yaml.Unmarshal(b, &m); err != nil {
			return nil, false, err
		}
		return m, true, nil
	}
	m, err := vault.ParseImport(string(b), format)
	if err != nil {
		return nil, false, err
	}
	return m, true, nil
}

func (p *DotenvFileProvider) Push(_ context.Context, connCfg, targetCfg map[string]any, source map[string]string, _ SecretDiff, _ bool) error {
	path, err := p.resolvePath(connCfg, targetCfg)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	format := strings.ToLower(strings.TrimSpace(strVal(targetCfg, "format")))
	if format == "" {
		format = "dotenv"
	}

	var content []byte
	switch format {
	case "json":
		content, err = json.MarshalIndent(source, "", "  ")
	case "yaml", "yml":
		content, err = yaml.Marshal(source)
	default:
		content = []byte("# Managed by Baoan (baoan.io) — do not edit manually\n" + vault.FormatDotenvMap(source))
	}
	if err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(path), ".baoan-sync-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if _, err := tmpFile.Write(content); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, path)
}
