package sync

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// GitLabCIProvider syncs environment-scoped CI/CD variables to a GitLab project
// via the GitLab REST API v4, automatically creating the named GitLab environment
// when it does not yet exist.
type GitLabCIProvider struct {
	AllowPrivate bool
}

func (p *GitLabCIProvider) Meta() ProviderMeta {
	return ProviderMeta{
		ID:          "gitlab_ci",
		Name:        "GitLab CI/CD",
		Description: "Sync environment-scoped CI/CD variables to a GitLab project (auto-creates the GitLab environment if missing).",
		ConnectionFields: []FieldSpec{
			{
				Name:        "base_url",
				Label:       "GitLab Instance URL",
				Type:        "url",
				Required:    false,
				Default:     "https://gitlab.com",
				Placeholder: "https://gitlab.com (or self-hosted GitLab URL)",
			},
			{
				Name:        "token",
				Label:       "GitLab Access Token (api scope)",
				Type:        "password",
				Required:    true,
				Secret:      true,
				Placeholder: "glpat-...",
			},
			{
				Name:     "insecure_skip_verify",
				Label:    "Skip TLS Verification",
				Type:     "select",
				Required: false,
				Default:  "false",
				Options: []SelectOption{
					{Value: "false", Label: "No (verify TLS certificate)"},
					{Value: "true", Label: "Yes (allow self-signed certificates)"},
				},
			},
		},
		TargetFields: []FieldSpec{
			{
				Name:        "project_id",
				Label:       "GitLab Project ID or Path",
				Type:        "text",
				Required:    true,
				Placeholder: "123456 or acme-group/backend-api",
			},
			{
				Name:        "environment_scope",
				Label:       "GitLab Environment Name",
				Type:        "text",
				Required:    true,
				Placeholder: "production (created automatically if missing)",
			},
			{
				Name:     "masked",
				Label:    "Mask Values in Job Logs",
				Type:     "select",
				Required: false,
				Default:  "auto",
				Options: []SelectOption{
					{Value: "auto", Label: "Auto (mask when value meets GitLab rules)"},
					{Value: "true", Label: "Always masked (strict)"},
					{Value: "false", Label: "Not masked"},
				},
			},
			{
				Name:     "protected",
				Label:    "Protected Variables",
				Type:     "select",
				Required: false,
				Default:  "false",
				Options: []SelectOption{
					{Value: "false", Label: "Available on all branches & tags"},
					{Value: "true", Label: "Protected branches & tags only"},
				},
			},
			{
				Name:     "raw",
				Label:    "Variable Expansion",
				Type:     "select",
				Required: false,
				Default:  "true",
				Options: []SelectOption{
					{Value: "true", Label: "Raw — keep $ literal (recommended for secrets)"},
					{Value: "false", Label: "Expandable — expand $variables in CI"},
				},
			},
		},
		SupportsFetch: true,
	}
}

func (p *GitLabCIProvider) ValidateConnection(_ context.Context, cfg map[string]any) error {
	if strings.TrimSpace(strVal(cfg, "token")) == "" {
		return errors.New("GitLab access token is required")
	}
	if b := strings.TrimSpace(strVal(cfg, "base_url")); b != "" {
		if err := validateHTTPURL(b, "GitLab base_url"); err != nil {
			return err
		}
	}
	return nil
}

func (p *GitLabCIProvider) ValidateTarget(targetCfg map[string]any) error {
	_, _, err := parseGitLabTarget(targetCfg)
	return err
}

func parseGitLabTarget(targetCfg map[string]any) (projectID, envName string, err error) {
	projectID = strings.TrimSpace(strVal(targetCfg, "project_id"))
	if projectID == "" || strings.ContainsAny(projectID, "?# \t\r\n") || strings.Contains(projectID, "..") {
		return "", "", errors.New("valid GitLab project_id (numeric ID or namespace/project path) is required")
	}
	envName = strings.TrimSpace(strVal(targetCfg, "environment_scope"))
	if envName == "" {
		return "", "", errors.New("GitLab environment_scope (environment name) is required")
	}
	if strings.Contains(envName, "*") {
		return "", "", errors.New("GitLab environment name cannot contain '*' — syncs must target a concrete environment")
	}
	return projectID, envName, nil
}

func (p *GitLabCIProvider) apiRoot(connCfg map[string]any) string {
	base := strings.TrimRight(strings.TrimSpace(strVal(connCfg, "base_url")), "/")
	if base == "" {
		base = "https://gitlab.com"
	}
	if strings.HasSuffix(base, "/api/v4") {
		return base
	}
	return base + "/api/v4"
}

func (p *GitLabCIProvider) httpClient(connCfg map[string]any) *http.Client {
	skip := strings.EqualFold(strVal(connCfg, "insecure_skip_verify"), "true")
	return newSafeSyncHTTPClient(20*time.Second, p.AllowPrivate, skip)
}

func (p *GitLabCIProvider) doGitLabJSON(ctx context.Context, client *http.Client, token, method, endpoint string, body any) (int, []byte, http.Header, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, rdr)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("PRIVATE-TOKEN", strings.TrimSpace(token))
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, data, resp.Header, nil
}

// canGitLabMask returns true when v satisfies GitLab's strict masked CI/CD variable constraints
// (minimum 8 chars, single-line, restricted safe character set).
func canGitLabMask(v string) bool {
	if len(v) < 8 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		ok := (c >= 'a' && c <= 'z') ||
			(c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') ||
			c == '_' || c == '+' || c == '=' || c == '/' || c == '@' || c == ':' || c == '.' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func resolveGitLabMasked(mode, value string) bool {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "true":
		return true
	case "false":
		return false
	default: // "auto" or empty
		return canGitLabMask(value)
	}
}

func (p *GitLabCIProvider) ensureEnvironment(ctx context.Context, client *http.Client, root, token, encodedProject, envName string) error {
	listURL := fmt.Sprintf("%s/projects/%s/environments?name=%s", root, encodedProject, url.QueryEscape(envName))
	status, body, _, err := p.doGitLabJSON(ctx, client, token, http.MethodGet, listURL, nil)
	if err != nil {
		return fmt.Errorf("gitlab check environment %q failed: %w", envName, err)
	}
	if status >= 300 {
		return fmt.Errorf("gitlab list environments HTTP %d: %s", status, strings.TrimSpace(string(body)))
	}
	var envs []struct {
		ID    int    `json:"id"`
		Name  string `json:"name"`
		State string `json:"state"`
	}
	if err := json.Unmarshal(body, &envs); err != nil {
		return fmt.Errorf("decode gitlab environments response: %w", err)
	}
	for _, e := range envs {
		if e.Name == envName {
			return nil
		}
	}

	createURL := fmt.Sprintf("%s/projects/%s/environments", root, encodedProject)
	cStatus, cBody, _, err := p.doGitLabJSON(ctx, client, token, http.MethodPost, createURL, map[string]string{
		"name": envName,
	})
	if err != nil {
		return fmt.Errorf("gitlab create environment %q failed: %w", envName, err)
	}
	if cStatus == http.StatusCreated || cStatus == http.StatusOK {
		return nil
	}
	// Handle race where another sync created the same environment concurrently.
	if cStatus == http.StatusBadRequest && strings.Contains(strings.ToLower(string(cBody)), "already been taken") {
		return nil
	}
	return fmt.Errorf("gitlab create environment %q HTTP %d: %s", envName, cStatus, strings.TrimSpace(string(cBody)))
}

type gitlabVariableRecord struct {
	Key              string `json:"key"`
	Value            string `json:"value"`
	VariableType     string `json:"variable_type"`
	EnvironmentScope string `json:"environment_scope"`
	Protected        bool   `json:"protected"`
	Masked           bool   `json:"masked"`
	Raw              bool   `json:"raw"`
}

func (p *GitLabCIProvider) FetchRemote(ctx context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error) {
	projectID, envName, err := parseGitLabTarget(targetCfg)
	if err != nil {
		return nil, false, err
	}
	token := strVal(connCfg, "token")
	root := p.apiRoot(connCfg)
	encodedProject := url.PathEscape(projectID)
	client := p.httpClient(connCfg)

	remote := map[string]string{}
	page := 1
	const maxPages = 50
	for page <= maxPages {
		endpoint := fmt.Sprintf("%s/projects/%s/variables?per_page=100&page=%d", root, encodedProject, page)
		status, body, hdrs, err := p.doGitLabJSON(ctx, client, token, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, false, fmt.Errorf("gitlab list variables failed: %w", err)
		}
		if status >= 300 {
			return nil, false, fmt.Errorf("gitlab list variables HTTP %d: %s", status, strings.TrimSpace(string(body)))
		}
		var vars []gitlabVariableRecord
		if err := json.Unmarshal(body, &vars); err != nil {
			return nil, false, fmt.Errorf("decode gitlab variables response: %w", err)
		}
		for _, v := range vars {
			if v.EnvironmentScope == envName {
				remote[v.Key] = v.Value
			}
		}
		nextPageStr := strings.TrimSpace(hdrs.Get("X-Next-Page"))
		if nextPageStr == "" {
			break
		}
		nextPage, convErr := strconv.Atoi(nextPageStr)
		if convErr != nil || nextPage <= page {
			break
		}
		page = nextPage
	}

	return remote, true, nil
}

func (p *GitLabCIProvider) Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error {
	projectID, envName, err := parseGitLabTarget(targetCfg)
	if err != nil {
		return err
	}
	token := strVal(connCfg, "token")
	root := p.apiRoot(connCfg)
	encodedProject := url.PathEscape(projectID)
	client := p.httpClient(connCfg)

	// Always ensure the target GitLab environment exists before syncing variables into its scope.
	if err := p.ensureEnvironment(ctx, client, root, token, encodedProject, envName); err != nil {
		return err
	}

	maskMode := strVal(targetCfg, "masked")
	protectedFlag := strings.EqualFold(strVal(targetCfg, "protected"), "true")
	rawFlag := !strings.EqualFold(strVal(targetCfg, "raw"), "false") // default true

	scopeFilter := "filter[environment_scope]=" + url.QueryEscape(envName)
	createEndpoint := fmt.Sprintf("%s/projects/%s/variables", root, encodedProject)

	buildPayload := func(key, value string, includeKey bool) map[string]any {
		payload := map[string]any{
			"value":             value,
			"variable_type":     "env_var",
			"environment_scope": envName,
			"protected":         protectedFlag,
			"masked":            resolveGitLabMasked(maskMode, value),
			"raw":               rawFlag,
		}
		if includeKey {
			payload["key"] = key
		}
		return payload
	}

	createVar := func(key, value string) (int, []byte, error) {
		st, b, _, reqErr := p.doGitLabJSON(ctx, client, token, http.MethodPost, createEndpoint, buildPayload(key, value, true))
		return st, b, reqErr
	}
	updateVar := func(key, value string) (int, []byte, error) {
		ep := fmt.Sprintf("%s/projects/%s/variables/%s?%s", root, encodedProject, url.PathEscape(key), scopeFilter)
		st, b, _, reqErr := p.doGitLabJSON(ctx, client, token, http.MethodPut, ep, buildPayload(key, value, false))
		return st, b, reqErr
	}

	toAdd := diff.Added
	toUpdate := diff.Updated
	if len(toAdd) == 0 && len(toUpdate) == 0 && len(diff.Unchanged) == 0 && len(source) > 0 {
		toAdd = make([]string, 0, len(source))
		for k := range source {
			toAdd = append(toAdd, k)
		}
		sort.Strings(toAdd)
	}

	for _, k := range toAdd {
		v, ok := source[k]
		if !ok {
			continue
		}
		status, body, reqErr := createVar(k, v)
		if reqErr != nil {
			return fmt.Errorf("gitlab create variable %s failed: %w", k, reqErr)
		}
		if status == http.StatusBadRequest && strings.Contains(strings.ToLower(string(body)), "already been taken") {
			status, body, reqErr = updateVar(k, v)
			if reqErr != nil {
				return fmt.Errorf("gitlab update variable %s failed: %w", k, reqErr)
			}
		}
		if status >= 300 {
			return fmt.Errorf("gitlab upsert variable %s HTTP %d: %s", k, status, strings.TrimSpace(string(body)))
		}
	}

	for _, k := range toUpdate {
		v, ok := source[k]
		if !ok {
			continue
		}
		status, body, reqErr := updateVar(k, v)
		if reqErr != nil {
			return fmt.Errorf("gitlab update variable %s failed: %w", k, reqErr)
		}
		if status == http.StatusNotFound {
			status, body, reqErr = createVar(k, v)
			if reqErr != nil {
				return fmt.Errorf("gitlab create variable %s failed: %w", k, reqErr)
			}
		}
		if status >= 300 {
			return fmt.Errorf("gitlab update variable %s HTTP %d: %s", k, status, strings.TrimSpace(string(body)))
		}
	}

	if deleteRemoved {
		for _, k := range diff.Deleted {
			delURL := fmt.Sprintf("%s/projects/%s/variables/%s?%s", root, encodedProject, url.PathEscape(k), scopeFilter)
			status, body, _, reqErr := p.doGitLabJSON(ctx, client, token, http.MethodDelete, delURL, nil)
			if reqErr != nil {
				return fmt.Errorf("gitlab delete variable %s failed: %w", k, reqErr)
			}
			if status >= 300 && status != http.StatusNotFound {
				return fmt.Errorf("gitlab delete variable %s HTTP %d: %s", k, status, strings.TrimSpace(string(body)))
			}
		}
	}

	return nil
}
