package store

import (
	"encoding/json"
	"time"
)

type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	PasswordHash string    `json:"-"`
	Role         string    `json:"role"`
	OIDCSub      *string   `json:"-"`
	TOTPEnabled  bool      `json:"totp_enabled,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type UserInvite struct {
	ID         string     `json:"id"`
	Email      string     `json:"email"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	InvitedBy  *string    `json:"invited_by,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

type UserSession struct {
	ID         string    `json:"id"`
	IPAddress  string    `json:"ip_address"`
	UserAgent  string    `json:"user_agent"`
	Current    bool      `json:"current"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type Project struct {
	ID           string        `json:"id"`
	Slug         string        `json:"slug"`
	Name         string        `json:"name"`
	Description  string        `json:"description"`
	EncryptedDEK []byte        `json:"-"`
	DEKNonce     []byte        `json:"-"`
	KeyVersion   int           `json:"key_version"`
	ProjectRole  string        `json:"project_role,omitempty"`
	CreatedAt    time.Time     `json:"created_at"`
	UpdatedAt    time.Time     `json:"updated_at"`
	Environments []Environment `json:"environments,omitempty"`
	SecretCount   int           `json:"secret_count,omitempty"`
	SyncCount     int           `json:"sync_count,omitempty"`
	SyncProviders []string      `json:"sync_providers,omitempty"`
	FindingCount  int           `json:"open_finding_count,omitempty"`
	IsFavorite    bool          `json:"is_favorite"`
}

type UserIdentity struct {
	ID               string    `json:"id"`
	UserID           string    `json:"user_id"`
	Provider         string    `json:"provider"`
	ProviderSubject  string    `json:"-"`
	ProviderEmail    string    `json:"provider_email"`
	ProviderUsername string    `json:"provider_username"`
	CreatedAt        time.Time `json:"created_at"`
}

type SSOProviderConfig struct {
	Provider              string    `json:"provider"`
	DisplayName           string    `json:"display_name"`
	Enabled               bool      `json:"enabled"`
	IssuerURL             string    `json:"issuer_url"`
	ClientID              string    `json:"client_id"`
	EncryptedClientSecret []byte    `json:"-"`
	SecretNonce           []byte    `json:"-"`
	HasClientSecret       bool      `json:"has_client_secret"`
	Source                string    `json:"source"` // "env" | "database" | "unconfigured"
	CallbackURL           string    `json:"callback_url,omitempty"`
	UpdatedAt             time.Time `json:"updated_at,omitempty"`
}

type SMTPSettings struct {
	Enabled              bool      `json:"enabled"`
	Host                 string    `json:"host"`
	Port                 int       `json:"port"`
	Username             string    `json:"username"`
	HasPassword          bool      `json:"has_password"`
	FromEmail            string    `json:"from_email"`
	FromName             string    `json:"from_name"`
	TLSMode              string    `json:"tls_mode"` // "starttls" | "tls" | "none"
	SkipTLSVerify        bool      `json:"skip_tls_verify"`
	AlertRadarFindings   bool      `json:"alert_radar_findings"`
	AlertSyncFailures    bool      `json:"alert_sync_failures"`
	AlertExtraRecipients string    `json:"alert_extra_recipients"`
	Source               string    `json:"source"` // "env" | "database" | "unconfigured"
	UpdatedAt            time.Time `json:"updated_at,omitempty"`
}

type DefaultEnvironmentSpec struct {
	Slug string `json:"slug"`
	Name string `json:"name"`
}

type SSORoleMapping struct {
	ClaimValue string `json:"claim_value"`
	Role       string `json:"role"` // owner | admin | member
}

type SSOPolicyLocks struct {
	DisableLocalRegistrationEnv bool `json:"disable_local_registration_env"`
	EnforceSSOEnv               bool `json:"enforce_sso_env"`
}

type SSOPolicy struct {
	DisableLocalRegistration bool             `json:"disable_local_registration"`
	EnforceSSO               bool             `json:"enforce_sso"`
	EnforceSSOAllowOwner     bool             `json:"enforce_sso_allow_owner"`
	AutoProvision            bool             `json:"sso_auto_provision"`
	AllowedDomains           []string         `json:"sso_allowed_domains"`
	RoleMappings             []SSORoleMapping `json:"sso_role_mappings"`
	Locks                    SSOPolicyLocks   `json:"locks"`
	UpdatedAt                time.Time        `json:"updated_at,omitempty"`
}

type GlobalSettings struct {
	DefaultEnvironments []DefaultEnvironmentSpec `json:"default_environments"`
	UpdatedAt           time.Time                `json:"updated_at,omitempty"`
}

type ProjectMember struct {
	ProjectID  string    `json:"project_id"`
	UserID     string    `json:"user_id"`
	Email      string    `json:"email"`
	Name       string    `json:"name"`
	GlobalRole string    `json:"global_role"`
	Role       string    `json:"role"` // owner | admin | editor | viewer
	CreatedAt  time.Time `json:"created_at"`
}

type CoolifyEnvTarget struct {
	Label        string `json:"label,omitempty"`
	ResourceType string `json:"resource_type"` // application | service
	ResourceUUID string `json:"resource_uuid"`
	IsPreview    bool   `json:"is_preview,omitempty"`
}

type Environment struct {
	ID             string             `json:"id"`
	ProjectID      string             `json:"project_id"`
	Slug           string             `json:"slug"`
	Name           string             `json:"name"`
	Position       int                `json:"position"`
	CoolifyTargets []CoolifyEnvTarget `json:"coolify_targets"`
	CreatedAt      time.Time          `json:"created_at"`
}

type Secret struct {
	ID             string    `json:"id"`
	ProjectID      string    `json:"project_id"`
	EnvironmentID  string    `json:"environment_id"`
	FolderPath     string    `json:"folder_path"`
	Key            string    `json:"key"`
	Value          string    `json:"value,omitempty"`
	ValueHash      string    `json:"value_hash,omitempty"`
	Description    string    `json:"description"`
	UsageScope     string    `json:"usage_scope"` // runtime | build | both
	CurrentVersion int       `json:"current_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type SecretVersion struct {
	ID         string    `json:"id"`
	SecretID   string    `json:"secret_id"`
	Version    int       `json:"version"`
	Value      string    `json:"value,omitempty"`
	KeyVersion int       `json:"key_version"`
	Comment    string    `json:"comment"`
	CreatedBy  string    `json:"created_by"`
	CreatedAt  time.Time `json:"created_at"`
}

type ServiceToken struct {
	ID               string     `json:"id"`
	ProjectID        string     `json:"project_id"`
	Name             string     `json:"name"`
	TokenPrefix      string     `json:"token_prefix"`
	Scopes           []string   `json:"scopes"`
	EnvironmentSlugs []string   `json:"environment_slugs"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
}

type MCPToken struct {
	ID            string     `json:"id"`
	UserID        string     `json:"user_id"`
	Name          string     `json:"name"`
	TokenPrefix   string     `json:"token_prefix"`
	Scopes        []string   `json:"scopes"`
	ProjectIDs    []string   `json:"project_ids"`
	AllowedHosts  []string   `json:"allowed_hosts"`
	TTLDays       int        `json:"ttl_days"`
	SlidingWindow bool       `json:"sliding_window"`
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	MaxExpiresAt  *time.Time `json:"max_expires_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

type AuditLog struct {
	ID           string         `json:"id"`
	ActorType    string         `json:"actor_type"`
	ActorID      string         `json:"actor_id"`
	ActorLabel   string         `json:"actor_label"`
	Action       string         `json:"action"`
	ResourceType string         `json:"resource_type"`
	ResourceID   string         `json:"resource_id"`
	ProjectID    *string        `json:"project_id,omitempty"`
	Metadata     map[string]any `json:"metadata"`
	IPAddress    string         `json:"-"`
	CreatedAt    time.Time      `json:"created_at"`
}

type SyncConnection struct {
	ID              string         `json:"id"`
	ProjectID       string         `json:"project_id,omitempty"`
	Scope           string         `json:"scope"` // organization | project
	Name            string         `json:"name"`
	Provider        string         `json:"provider"`
	EncryptedConfig []byte         `json:"-"`
	ConfigNonce     []byte         `json:"-"`
	ConfigPreview   map[string]any `json:"config_preview,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type SecretSync struct {
	ID              string         `json:"id"`
	ProjectID       string         `json:"project_id"`
	EnvironmentID   string         `json:"environment_id,omitempty"`
	EnvironmentSlug string         `json:"environment_slug,omitempty"`
	FolderPath      string         `json:"folder_path"`
	ConnectionID    string         `json:"connection_id"`
	ConnectionName  string         `json:"connection_name,omitempty"`
	ConnectionScope string         `json:"connection_scope,omitempty"`
	Provider        string         `json:"provider,omitempty"`
	Name            string         `json:"name"`
	TargetConfig    map[string]any `json:"target_config"`
	SecretScope     string         `json:"secret_scope"` // all | runtime | build
	AutoSync        bool           `json:"auto_sync"`
	DeleteRemoved   bool           `json:"delete_removed"`
	Enabled         bool           `json:"enabled"`
	LastSyncedAt    *time.Time     `json:"last_synced_at,omitempty"`
	LastStatus      string         `json:"last_status"`
	LastError       string         `json:"last_error"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
}

type SyncRun struct {
	ID           string         `json:"id"`
	SyncID       string         `json:"sync_id"`
	Trigger      string         `json:"trigger"`
	Status       string         `json:"status"`
	AddedCount   int            `json:"added_count"`
	UpdatedCount int            `json:"updated_count"`
	DeletedCount int            `json:"deleted_count"`
	DiffSummary  map[string]any `json:"diff_summary"`
	ErrorMessage string         `json:"error_message"`
	StartedAt    time.Time      `json:"started_at"`
	FinishedAt   *time.Time     `json:"finished_at,omitempty"`
}

// Agent Vault models
type AgentInjectionRule struct {
	SecretKey           string   `json:"secret_key"`
	AllowedHosts        []string `json:"allowed_hosts"`
	AllowedPathPrefixes []string `json:"allowed_path_prefixes,omitempty"`
	AllowedMethods      []string `json:"allowed_methods,omitempty"`
	InjectAs            string   `json:"inject_as"` // bearer | header | basic | query
	HeaderName          string   `json:"header_name,omitempty"`
	HeaderPrefix        string   `json:"header_prefix,omitempty"`
	QueryParam          string   `json:"query_param,omitempty"`
	BasicUsername       string   `json:"basic_username,omitempty"`
}

type MCPPolicy struct {
	Enabled    bool     `json:"enabled"`
	AllowTools []string `json:"allow_tools,omitempty"` // glob patterns e.g. "read_*", "github.get_*"
	DenyTools  []string `json:"deny_tools,omitempty"`  // glob patterns e.g. "delete_*", "*_drop"
}

type AgentBundle struct {
	ID              string               `json:"id"`
	ProjectID       string               `json:"project_id"`
	EnvironmentID   string               `json:"environment_id"`
	EnvironmentSlug string               `json:"environment_slug,omitempty"`
	FolderPath      string               `json:"folder_path"`
	Name            string               `json:"name"`
	Description     string               `json:"description"`
	DefaultAction   string               `json:"default_action"` // deny | passthrough
	Rules           []AgentInjectionRule `json:"rules"`
	MCPPolicy       MCPPolicy            `json:"mcp_policy"`
	CreatedAt       time.Time            `json:"created_at"`
	UpdatedAt       time.Time            `json:"updated_at"`
}

type AgentSession struct {
	ID            string     `json:"id"`
	BundleID      string     `json:"bundle_id"`
	BundleName    string     `json:"bundle_name,omitempty"`
	Label         string     `json:"label"`
	TokenPrefix   string     `json:"token_prefix"`
	TTLMinutes    int        `json:"ttl_minutes"`
	SlidingWindow bool       `json:"sliding_window"`
	ExpiresAt     time.Time  `json:"expires_at"`
	MaxExpiresAt  *time.Time `json:"max_expires_at,omitempty"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	RevokedAt     *time.Time `json:"revoked_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

type AgentAuditEvent struct {
	ID                    string    `json:"id"`
	SessionID             *string   `json:"session_id,omitempty"`
	BundleID              string    `json:"bundle_id"`
	Protocol              string    `json:"protocol"`
	Method                string    `json:"method"`
	TargetHost            string    `json:"target_host"`
	TargetPath            string    `json:"target_path"`
	MCPTool               string    `json:"mcp_tool"`
	Decision              string    `json:"decision"`
	StatusCode            int       `json:"status_code"`
	InjectedSecrets       []string  `json:"injected_secrets"`
	RedactedResponseCount int       `json:"redacted_response_count"`
	LatencyMs             int       `json:"latency_ms"`
	CreatedAt             time.Time `json:"created_at"`
}

// Radar models
type RadarSource struct {
	ID             string     `json:"id"`
	ProjectID      string     `json:"project_id"`
	Name           string     `json:"name"`
	Provider       string     `json:"provider"`
	RepoURL        string     `json:"repo_url"`
	Branch         string     `json:"branch"`
	HasAccessToken bool       `json:"has_access_token"`
	Enabled        bool       `json:"enabled"`
	LastScannedAt  *time.Time `json:"last_scanned_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type RadarRule struct {
	ID               string    `json:"id"`
	ProjectID        *string   `json:"project_id,omitempty"`
	RuleID           string    `json:"rule_id"`
	Name             string    `json:"name"`
	Pattern          string    `json:"pattern"`
	EntropyThreshold float64   `json:"entropy_threshold"`
	Severity         string    `json:"severity"`
	Enabled          bool      `json:"enabled"`
	Builtin          bool      `json:"builtin"`
	CreatedAt        time.Time `json:"created_at,omitempty"`
}

type RadarFinding struct {
	ID                   string    `json:"id"`
	SourceID             *string   `json:"source_id,omitempty"`
	ProjectID            string    `json:"project_id"`
	RuleID               string    `json:"rule_id"`
	RuleName             string    `json:"rule_name"`
	Severity             string    `json:"severity"`
	FilePath             string    `json:"file_path"`
	LineNumber           int       `json:"line_number"`
	CommitSHA            string    `json:"commit_sha"`
	Author               string    `json:"author"`
	Fingerprint          string    `json:"fingerprint"`
	MatchPreviewRedacted string    `json:"match_preview_redacted"`
	Status               string    `json:"status"`
	ResolvedBy           string    `json:"resolved_by"`
	CreatedAt            time.Time `json:"created_at"`
	UpdatedAt            time.Time `json:"updated_at"`
}

type Job struct {
	ID          int64           `json:"id"`
	Kind        string          `json:"kind"`
	Payload     json.RawMessage `json:"payload"`
	Status      string          `json:"status"`
	Attempts    int             `json:"attempts"`
	MaxAttempts int             `json:"max_attempts"`
	LastError   string          `json:"last_error"`
}
