package radar

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"strings"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RemoteRepoScanner executes a remote Git repository scan (locally or inside an isolated sandbox).
type RemoteRepoScanner interface {
	ScanRemoteRepo(ctx context.Context, repoURL, branch string, customRules []store.RadarRule) ([]Match, error)
}

// AuthRemoteRepoScanner extends RemoteRepoScanner with authenticated private-repository cloning.
type AuthRemoteRepoScanner interface {
	RemoteRepoScanner
	ScanRemoteRepoWithAuth(ctx context.Context, repoURL, branch, provider, accessToken string, customRules []store.RadarRule) ([]Match, error)
}

// NewFindingsHook is invoked whenever RecordFindings inserts one or more brand-new exposed credentials.
type NewFindingsHook func(ctx context.Context, projectID string, sourceID *string, newMatches []Match)

type Service struct {
	store           *store.Store
	cipher          *crypto.Cipher
	allowPrivate    bool
	remoteScanner   RemoteRepoScanner
	newFindingsHook NewFindingsHook
}

func NewService(st *store.Store, c *crypto.Cipher, allowPrivate bool) *Service {
	return &Service{store: st, cipher: c, allowPrivate: allowPrivate}
}

// SetRemoteScanner configures a sandboxed RemoteRepoScanner (e.g. sidecar or Kubernetes Job driver).
func (s *Service) SetRemoteScanner(scanner RemoteRepoScanner) {
	s.remoteScanner = scanner
}

// SetNewFindingsHook registers a callback invoked once per scan batch containing newly discovered findings.
func (s *Service) SetNewFindingsHook(fn NewFindingsHook) {
	s.newFindingsHook = fn
}

func (s *Service) CreateSource(ctx context.Context, projectID, name, provider, repoURL, branch, accessToken string) (*store.RadarSource, string, error) {
	if strings.TrimSpace(name) == "" {
		return nil, "", errors.New("source name is required")
	}
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "github"
	}
	if provider != "github" && provider != "gitlab" && provider != "git_url" {
		return nil, "", errors.New("provider must be github, gitlab, or git_url")
	}
	branch = strings.TrimSpace(branch)
	if branch == "" {
		branch = "main"
	}
	if err := ValidateBranch(branch); err != nil {
		return nil, "", err
	}
	repoURL = strings.TrimSpace(repoURL)
	if repoURL != "" {
		if err := ValidateRepoURL(ctx, repoURL, s.allowPrivate); err != nil {
			return nil, "", err
		}
	}
	accessToken = strings.TrimSpace(accessToken)
	webhookSecret, _, whHash, err := crypto.GeneratePrefixedToken("bn_wh_")
	if err != nil {
		return nil, "", err
	}
	src := &store.RadarSource{
		ID:             uuid.NewString(),
		ProjectID:      projectID,
		Name:           strings.TrimSpace(name),
		Provider:       provider,
		RepoURL:        repoURL,
		Branch:         branch,
		HasAccessToken: accessToken != "",
		Enabled:        true,
	}
	var encSecret, nonce []byte
	var encToken, tokenNonce []byte
	if s.cipher != nil {
		encSecret, nonce, err = s.cipher.EncryptWithMaster([]byte(webhookSecret), crypto.RadarWebhookAAD(projectID, src.ID))
		if err != nil {
			return nil, "", err
		}
		if accessToken != "" {
			encToken, tokenNonce, err = s.cipher.EncryptWithMaster([]byte(accessToken), crypto.RadarAccessTokenAAD(projectID, src.ID))
			if err != nil {
				return nil, "", err
			}
		}
	}
	err = s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO radar_sources(
			id, project_id, name, provider, repo_url, branch,
			webhook_secret_hash, encrypted_webhook_secret, webhook_secret_nonce,
			encrypted_access_token, access_token_nonce, enabled
		)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,TRUE)
		RETURNING created_at
	`, src.ID, src.ProjectID, src.Name, src.Provider, src.RepoURL, src.Branch, whHash, encSecret, nonce, encToken, tokenNonce).Scan(&src.CreatedAt)
	if err != nil {
		return nil, "", err
	}
	src.RepoURL = RedactURLCredentials(src.RepoURL)
	return src, webhookSecret, nil
}

func (s *Service) UpdateSource(ctx context.Context, projectID, sourceID, name, repoURL, branch string, enabled *bool, accessToken string, clearAccessToken bool) (*store.RadarSource, error) {
	var cur store.RadarSource
	var curEncTok, curTokNonce []byte
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT id, project_id, name, provider, repo_url, branch, enabled, last_scanned_at, created_at,
		       encrypted_access_token, access_token_nonce
		FROM radar_sources WHERE id = $1 AND project_id = $2
	`, sourceID, projectID).Scan(
		&cur.ID, &cur.ProjectID, &cur.Name, &cur.Provider, &cur.RepoURL, &cur.Branch,
		&cur.Enabled, &cur.LastScannedAt, &cur.CreatedAt, &curEncTok, &curTokNonce,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errors.New("radar source not found")
	}
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(name) != "" {
		cur.Name = strings.TrimSpace(name)
	}
	if strings.TrimSpace(branch) != "" {
		if err := ValidateBranch(branch); err != nil {
			return nil, err
		}
		cur.Branch = strings.TrimSpace(branch)
	}
	if repoURL != "" {
		repoURL = strings.TrimSpace(repoURL)
		if err := ValidateRepoURL(ctx, repoURL, s.allowPrivate); err != nil {
			return nil, err
		}
		cur.RepoURL = repoURL
	}
	if enabled != nil {
		cur.Enabled = *enabled
	}

	accessToken = strings.TrimSpace(accessToken)
	if clearAccessToken {
		curEncTok = nil
		curTokNonce = nil
	} else if accessToken != "" {
		if s.cipher == nil {
			return nil, errors.New("encryption cipher not initialized")
		}
		curEncTok, curTokNonce, err = s.cipher.EncryptWithMaster([]byte(accessToken), crypto.RadarAccessTokenAAD(projectID, sourceID))
		if err != nil {
			return nil, err
		}
	}

	_, err = s.store.DB(ctx).Exec(ctx, `
		UPDATE radar_sources
		SET name = $3, repo_url = $4, branch = $5, enabled = $6,
		    encrypted_access_token = $7, access_token_nonce = $8
		WHERE id = $1 AND project_id = $2
	`, sourceID, projectID, cur.Name, cur.RepoURL, cur.Branch, cur.Enabled, curEncTok, curTokNonce)
	if err != nil {
		return nil, err
	}
	cur.HasAccessToken = len(curEncTok) > 0
	cur.RepoURL = RedactURLCredentials(cur.RepoURL)
	return &cur, nil
}

func (s *Service) ListSources(ctx context.Context, projectID string) ([]store.RadarSource, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, project_id, name, provider, repo_url, branch,
		       (encrypted_access_token IS NOT NULL AND octet_length(encrypted_access_token) > 0) AS has_access_token,
		       enabled, last_scanned_at, created_at
		FROM radar_sources WHERE project_id = $1 ORDER BY created_at DESC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []store.RadarSource{}
	for rows.Next() {
		var src store.RadarSource
		if err := rows.Scan(&src.ID, &src.ProjectID, &src.Name, &src.Provider, &src.RepoURL, &src.Branch, &src.HasAccessToken, &src.Enabled, &src.LastScannedAt, &src.CreatedAt); err != nil {
			return nil, err
		}
		src.RepoURL = RedactURLCredentials(src.RepoURL)
		out = append(out, src)
	}
	return out, nil
}

func (s *Service) DeleteSource(ctx context.Context, projectID, sourceID string) error {
	_, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM radar_sources WHERE id = $1 AND project_id = $2`, sourceID, projectID)
	return err
}

func (s *Service) GetSource(ctx context.Context, sourceID string) (*store.RadarSource, string, string, error) {
	var src store.RadarSource
	var whHash string
	var encSecret, nonce []byte
	err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT id, project_id, name, provider, repo_url, branch, enabled, last_scanned_at, created_at,
		       webhook_secret_hash, encrypted_webhook_secret, webhook_secret_nonce
		FROM radar_sources WHERE id = $1
	`, sourceID).Scan(&src.ID, &src.ProjectID, &src.Name, &src.Provider, &src.RepoURL, &src.Branch, &src.Enabled, &src.LastScannedAt, &src.CreatedAt, &whHash, &encSecret, &nonce)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, "", "", errors.New("radar source not found")
	}
	if err != nil {
		return nil, "", "", err
	}
	var rawSecret string
	if s.cipher != nil && len(encSecret) > 0 && len(nonce) > 0 {
		if pt, derr := s.cipher.DecryptWithMaster(encSecret, nonce, crypto.RadarWebhookAAD(src.ProjectID, src.ID)); derr == nil {
			rawSecret = string(pt)
		}
	}
	return &src, whHash, rawSecret, nil
}

func (s *Service) ListRules(ctx context.Context, projectID string) ([]store.RadarRule, error) {
	out := BuiltinRules()
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT id, project_id, rule_id, name, pattern, entropy_threshold, severity, enabled, created_at
		FROM radar_rules WHERE project_id = $1 ORDER BY created_at DESC
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r store.RadarRule
		if err := rows.Scan(&r.ID, &r.ProjectID, &r.RuleID, &r.Name, &r.Pattern, &r.EntropyThreshold, &r.Severity, &r.Enabled, &r.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *Service) CreateCustomRule(ctx context.Context, projectID, ruleID, name, pattern, severity string, entropy float64) (*store.RadarRule, error) {
	if strings.TrimSpace(ruleID) == "" || strings.TrimSpace(pattern) == "" {
		return nil, errors.New("rule_id and pattern are required")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return nil, errors.New("invalid regex pattern: " + err.Error())
	}
	if severity == "" {
		severity = "high"
	}
	r := &store.RadarRule{
		ID:               uuid.NewString(),
		ProjectID:        &projectID,
		RuleID:           strings.TrimSpace(ruleID),
		Name:             strings.TrimSpace(name),
		Pattern:          pattern,
		EntropyThreshold: entropy,
		Severity:         severity,
		Enabled:          true,
	}
	err := s.store.DB(ctx).QueryRow(ctx, `
		INSERT INTO radar_rules(id, project_id, rule_id, name, pattern, entropy_threshold, severity, enabled)
		VALUES($1,$2,$3,$4,$5,$6,$7,TRUE)
		RETURNING created_at
	`, r.ID, r.ProjectID, r.RuleID, r.Name, r.Pattern, r.EntropyThreshold, r.Severity).Scan(&r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return r, nil
}

func (s *Service) DeleteCustomRule(ctx context.Context, projectID, id string) error {
	_, err := s.store.DB(ctx).Exec(ctx, `DELETE FROM radar_rules WHERE id = $1 AND project_id = $2`, id, projectID)
	return err
}

func (s *Service) customRulesForProject(ctx context.Context, projectID string) ([]store.RadarRule, error) {
	rows, err := s.store.DB(ctx).Query(ctx, `
		SELECT rule_id, name, pattern, entropy_threshold, severity, enabled
		FROM radar_rules WHERE project_id = $1 AND enabled = TRUE
	`, projectID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var custom []store.RadarRule
	for rows.Next() {
		var r store.RadarRule
		if err := rows.Scan(&r.RuleID, &r.Name, &r.Pattern, &r.EntropyThreshold, &r.Severity, &r.Enabled); err != nil {
			return nil, err
		}
		custom = append(custom, r)
	}
	return custom, nil
}

func (s *Service) EngineForProject(ctx context.Context, projectID string) (*Engine, error) {
	custom, err := s.customRulesForProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	return NewEngine(custom), nil
}

// ScanContent scans pasted text, code, or git diffs immediately and persists any findings.
func (s *Service) ScanContent(ctx context.Context, projectID string, sourceID *string, content, filePath, commitSHA, author string, persist bool) ([]Match, error) {
	eng, err := s.EngineForProject(ctx, projectID)
	if err != nil {
		return nil, err
	}
	if filePath == "" {
		filePath = "inline-scan.txt"
	}
	matches := eng.ScanText(content, filePath, commitSHA, author)
	if persist && len(matches) > 0 {
		if err := s.RecordFindings(ctx, projectID, sourceID, matches); err != nil {
			return matches, err
		}
	}
	return matches, nil
}

// ScanSourceForProject clones and scans a Git repository source strictly belonging to projectID.
func (s *Service) ScanSourceForProject(ctx context.Context, projectID, sourceID string) ([]Match, error) {
	return s.scanSource(ctx, projectID, sourceID)
}

// ScanSource clones and scans a configured Git repository source (used by background worker).
func (s *Service) ScanSource(ctx context.Context, sourceID string) ([]Match, error) {
	return s.scanSource(ctx, "", sourceID)
}

func (s *Service) sourceAccessToken(ctx context.Context, projectID, sourceID string) string {
	if s.cipher == nil {
		return ""
	}
	var encTok, nonce []byte
	if err := s.store.DB(ctx).QueryRow(ctx, `
		SELECT encrypted_access_token, access_token_nonce FROM radar_sources WHERE id = $1 AND project_id = $2
	`, sourceID, projectID).Scan(&encTok, &nonce); err != nil || len(encTok) == 0 || len(nonce) == 0 {
		return ""
	}
	pt, err := s.cipher.DecryptWithMaster(encTok, nonce, crypto.RadarAccessTokenAAD(projectID, sourceID))
	if err != nil {
		return ""
	}
	return string(pt)
}

func (s *Service) scanSource(ctx context.Context, projectID, sourceID string) ([]Match, error) {
	src, _, _, err := s.GetSource(ctx, sourceID)
	if err != nil {
		return nil, err
	}
	if projectID != "" && src.ProjectID != projectID {
		return nil, errors.New("radar source not found")
	}
	if src.RepoURL == "" {
		return nil, errors.New("source has no repo_url configured")
	}
	customRules, err := s.customRulesForProject(ctx, src.ProjectID)
	if err != nil {
		return nil, err
	}
	accessToken := s.sourceAccessToken(ctx, src.ProjectID, src.ID)
	var matches []Match
	if s.remoteScanner != nil {
		if authScanner, ok := s.remoteScanner.(AuthRemoteRepoScanner); ok {
			matches, err = authScanner.ScanRemoteRepoWithAuth(ctx, src.RepoURL, src.Branch, src.Provider, accessToken, customRules)
		} else {
			matches, err = s.remoteScanner.ScanRemoteRepo(ctx, src.RepoURL, src.Branch, customRules)
		}
	} else {
		matches, err = NewEngine(customRules).ScanRemoteRepoWithAuth(ctx, src.RepoURL, src.Branch, src.Provider, accessToken, s.allowPrivate)
	}
	if err != nil {
		return nil, err
	}
	if err := s.RecordFindings(ctx, src.ProjectID, &src.ID, matches); err != nil {
		return matches, err
	}
	_, _ = s.store.DB(ctx).Exec(ctx, `UPDATE radar_sources SET last_scanned_at = NOW() WHERE id = $1`, src.ID)
	return matches, nil
}

func (s *Service) RecordFindings(ctx context.Context, projectID string, sourceID *string, matches []Match) error {
	var newlyInserted []Match
	for _, m := range matches {
		var inserted bool
		err := s.store.DB(ctx).QueryRow(ctx, `
			INSERT INTO radar_findings(
				id, source_id, project_id, rule_id, rule_name, severity, file_path, line_number,
				commit_sha, author, fingerprint, match_preview_redacted, status
			)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'open')
			ON CONFLICT (project_id, fingerprint) DO UPDATE
			SET updated_at = NOW(), line_number = EXCLUDED.line_number, commit_sha = COALESCE(NULLIF(EXCLUDED.commit_sha, ''), radar_findings.commit_sha)
			RETURNING (xmax = 0)
		`, uuid.NewString(), sourceID, projectID, m.RuleID, m.RuleName, m.Severity, m.FilePath, m.LineNumber, m.CommitSHA, m.Author, m.Fingerprint, m.MatchPreviewRedacted).Scan(&inserted)
		if err != nil {
			return err
		}
		if inserted {
			newlyInserted = append(newlyInserted, m)
		}
	}
	if len(newlyInserted) > 0 && s.newFindingsHook != nil {
		s.newFindingsHook(ctx, projectID, sourceID, newlyInserted)
	}
	return nil
}

func (s *Service) ListFindings(ctx context.Context, projectID, status string) ([]store.RadarFinding, error) {
	query := `
		SELECT id, source_id, project_id, rule_id, rule_name, severity, file_path, line_number,
		       commit_sha, author, fingerprint, match_preview_redacted, status, resolved_by, created_at, updated_at
		FROM radar_findings
		WHERE project_id = $1
	`
	args := []any{projectID}
	if status != "" && status != "all" {
		query += ` AND status = $2`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC LIMIT 200`

	rows, err := s.store.DB(ctx).Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []store.RadarFinding{}
	for rows.Next() {
		var f store.RadarFinding
		if err := rows.Scan(
			&f.ID, &f.SourceID, &f.ProjectID, &f.RuleID, &f.RuleName, &f.Severity, &f.FilePath, &f.LineNumber,
			&f.CommitSHA, &f.Author, &f.Fingerprint, &f.MatchPreviewRedacted, &f.Status, &f.ResolvedBy, &f.CreatedAt, &f.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func (s *Service) UpdateFindingStatus(ctx context.Context, projectID, findingID, status, actor string) error {
	if status != "open" && status != "ignored" && status != "resolved" {
		return errors.New("status must be open, ignored, or resolved")
	}
	_, err := s.store.DB(ctx).Exec(ctx, `
		UPDATE radar_findings
		SET status = $3, resolved_by = $4, updated_at = NOW()
		WHERE id = $1 AND project_id = $2
	`, findingID, projectID, status, actor)
	return err
}

// VerifyGitHubSignature validates X-Hub-Signature-256 against the raw webhook secret.
func VerifyGitHubSignature(secret string, payload []byte, sigHeader string) bool {
	if secret == "" || sigHeader == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(sigHeader))
}
