package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// RLSActor carries the verified identity signed into PostgreSQL's transaction-local
// baoan.ctx setting so PostgreSQL Row-Level Security enforces RBAC on every query.
type RLSActor struct {
	ActorType  string   `json:"actor_type"` // system | user | service_token | mcp_token | agent_session | project_worker | anonymous
	UserID     string   `json:"user_id,omitempty"`
	UserRole   string   `json:"user_role,omitempty"`
	ProjectID  string   `json:"project_id,omitempty"`  // service_token | agent_session | project_worker
	EnvID      string   `json:"env_id,omitempty"`      // agent_session
	Envs       []string `json:"envs,omitempty"`        // service_token
	ProjectIDs []string `json:"project_ids,omitempty"` // mcp_token
	Scopes     []string `json:"scopes,omitempty"`      // service_token | mcp_token
	Exp        int64    `json:"exp"`
}

type rlsActorCtxKey struct{}

// WithRLSActor attaches an RLSActor to ctx so all subsequent store.DB(ctx) / BeginTx(ctx)
// operations execute under the unprivileged baoan_app role with HMAC-signed PostgreSQL RLS context.
func WithRLSActor(ctx context.Context, actor RLSActor) context.Context {
	return context.WithValue(ctx, rlsActorCtxKey{}, actor)
}

func WithSystemActor(ctx context.Context) context.Context {
	return WithRLSActor(ctx, RLSActor{ActorType: "system"})
}

func WithAnonymousActor(ctx context.Context) context.Context {
	return WithRLSActor(ctx, RLSActor{ActorType: "anonymous"})
}

func WithProjectWorkerActor(ctx context.Context, projectID string) context.Context {
	return WithRLSActor(ctx, RLSActor{
		ActorType: "project_worker",
		ProjectID: strings.TrimSpace(projectID),
	})
}

func WithAgentSessionActor(ctx context.Context, projectID, envID string) context.Context {
	return WithRLSActor(ctx, RLSActor{
		ActorType: "agent_session",
		ProjectID: strings.TrimSpace(projectID),
		EnvID:     strings.TrimSpace(envID),
	})
}

func RLSActorFromContext(ctx context.Context) (RLSActor, bool) {
	if ctx == nil {
		return RLSActor{}, false
	}
	a, ok := ctx.Value(rlsActorCtxKey{}).(RLSActor)
	return a, ok
}

// DBTX is the minimal query interface satisfied by both pgxpool.Pool, pgx.Tx,
// and Baoan's RLS-enforced micro-transaction executor.
type DBTX interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// SignRLSContext encodes and HMAC-SHA256 signs an RLSActor for SET LOCAL baoan.ctx.
// PostgreSQL verifies this signature against _baoan_rls_config inside a SECURITY DEFINER
// function that baoan_app cannot read or forge.
func (s *Store) SignRLSContext(actor RLSActor) (string, error) {
	if len(s.rlsSecret) == 0 {
		return "", errors.New("RLS signing secret not initialized")
	}
	if actor.ActorType == "" {
		actor.ActorType = "anonymous"
	}
	if actor.Exp == 0 {
		actor.Exp = time.Now().UTC().Add(5 * time.Minute).Unix()
	}
	raw, err := json.Marshal(actor)
	if err != nil {
		return "", err
	}
	payloadB64 := base64.StdEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, s.rlsSecret)
	mac.Write([]byte(payloadB64))
	sigHex := hex.EncodeToString(mac.Sum(nil))
	return payloadB64 + "." + sigHex, nil
}

// RLSEnabled reports whether queries with an RLSActor run on a dedicated unprivileged
// PostgreSQL role (NOSUPERUSER NOBYPASSRLS) with FORCE ROW LEVEL SECURITY active.
func (s *Store) RLSEnabled() bool {
	return s != nil && s.rlsActive && s.appPool != nil
}

// RLSRoleName returns the PostgreSQL role name backing the unprivileged app pool (if active).
func (s *Store) RLSRoleName() string {
	if s == nil {
		return ""
	}
	return s.rlsRoleName
}

// AppPool returns the unprivileged RLS-enforced pgxpool.Pool (intended for diagnostics and
// direct-SQL RLS isolation testing). Returns nil when RLS role enforcement is inactive.
func (s *Store) AppPool() *pgxpool.Pool {
	if s == nil {
		return nil
	}
	return s.appPool
}

// DB returns a query executor scoped to the RLSActor in ctx.
// When an authenticated/anonymous RLSActor is attached and RLS is active, every query
// runs on the unprivileged baoan_app pool inside a transaction with HMAC-signed baoan.ctx.
func (s *Store) DB(ctx context.Context) DBTX {
	actor, ok := RLSActorFromContext(ctx)
	if ok && actor.ActorType != "system" && s.rlsActive && s.appPool != nil {
		return &rlsExecutor{store: s, actor: actor}
	}
	return s.Pool
}

// BeginTx starts a PostgreSQL transaction. When ctx carries a non-system RLSActor and
// RLS is active, the transaction is opened on the unprivileged baoan_app pool with
// SET LOCAL baoan.ctx pre-populated before returning.
func (s *Store) BeginTx(ctx context.Context) (pgx.Tx, error) {
	actor, ok := RLSActorFromContext(ctx)
	if ok && actor.ActorType != "system" && s.rlsActive && s.appPool != nil {
		return s.beginRLSTx(ctx, actor)
	}
	return s.Pool.Begin(ctx)
}

func rollbackTx(tx pgx.Tx) {
	if tx == nil {
		return
	}
	rbCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = tx.Rollback(rbCtx)
}

func (s *Store) beginRLSTx(ctx context.Context, actor RLSActor) (pgx.Tx, error) {
	signed, err := s.SignRLSContext(actor)
	if err != nil {
		return nil, err
	}
	tx, err := s.appPool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('baoan.ctx', $1, true)`, signed); err != nil {
		rollbackTx(tx)
		return nil, fmt.Errorf("set RLS context: %w", err)
	}
	return tx, nil
}

type rlsExecutor struct {
	store *Store
	actor RLSActor
}

func (e *rlsExecutor) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tx, err := e.store.beginRLSTx(ctx, e.actor)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	tag, err := tx.Exec(ctx, sql, args...)
	if err != nil {
		rollbackTx(tx)
		return tag, err
	}
	if err := tx.Commit(ctx); err != nil {
		return tag, err
	}
	return tag, nil
}

func (e *rlsExecutor) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	return &rlsRow{
		ctx:   ctx,
		store: e.store,
		actor: e.actor,
		sql:   sql,
		args:  args,
	}
}

func (e *rlsExecutor) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	tx, err := e.store.beginRLSTx(ctx, e.actor)
	if err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		rollbackTx(tx)
		return nil, err
	}
	return &rlsRows{Rows: rows, tx: tx, ctx: ctx}, nil
}

type rlsRow struct {
	ctx   context.Context
	store *Store
	actor RLSActor
	sql   string
	args  []any
}

func (r *rlsRow) Scan(dest ...any) error {
	tx, err := r.store.beginRLSTx(r.ctx, r.actor)
	if err != nil {
		return err
	}
	scanErr := tx.QueryRow(r.ctx, r.sql, r.args...).Scan(dest...)
	if scanErr != nil {
		rollbackTx(tx)
		return scanErr
	}
	return tx.Commit(r.ctx)
}

type rlsRows struct {
	pgx.Rows
	tx        pgx.Tx
	ctx       context.Context
	closeOnce sync.Once
}

func (r *rlsRows) Next() bool {
	if r.Rows.Next() {
		return true
	}
	r.Close()
	return false
}

func (r *rlsRows) Close() {
	r.closeOnce.Do(func() {
		r.Rows.Close()
		commitCtx := r.ctx
		if commitCtx == nil || commitCtx.Err() != nil {
			var cancel context.CancelFunc
			commitCtx, cancel = context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
		}
		if r.Rows.Err() != nil {
			_ = r.tx.Rollback(commitCtx)
		} else {
			_ = r.tx.Commit(commitCtx)
		}
	})
}

var rlsAppTables = []string{
	"users",
	"sessions",
	"projects",
	"project_members",
	"environments",
	"secrets",
	"secret_versions",
	"service_tokens",
	"audit_logs",
	"sync_connections",
	"secret_syncs",
	"sync_runs",
	"jobs",
	"agent_bundles",
	"agent_sessions",
	"agent_audit_events",
	"radar_sources",
	"radar_rules",
	"radar_findings",
	"user_identities",
	"sso_providers",
	"user_invites",
	"user_recovery_codes",
	"smtp_settings",
	"password_reset_tokens",
	"global_settings",
	"user_project_favorites",
	"mcp_tokens",
}

func (s *Store) initRLS(ctx context.Context, primaryDatabaseURL, explicitAppDatabaseURL string) error {
	var secret []byte
	if err := s.Pool.QueryRow(ctx, `SELECT signing_key FROM _baoan_rls_config WHERE id = 1`).Scan(&secret); err != nil {
		return fmt.Errorf("load RLS signing secret: %w", err)
	}
	if len(secret) < 16 {
		return errors.New("invalid RLS signing secret length")
	}
	s.rlsSecret = secret

	// Case 1: Explicit BAOAN_APP_DATABASE_URL provided by operator (e.g. managed Postgres).
	if strings.TrimSpace(explicitAppDatabaseURL) != "" {
		appPool, err := openPoolWithRetries(ctx, explicitAppDatabaseURL)
		if err != nil {
			return fmt.Errorf("connect BAOAN_APP_DATABASE_URL: %w", err)
		}
		var roleName string
		var isSuper, bypassRLS, ownsTables bool
		if err := appPool.QueryRow(ctx, `
			SELECT current_user,
			       r.rolsuper,
			       r.rolbypassrls,
			       COALESCE((
			           SELECT pg_has_role(current_user, c.relowner, 'MEMBER')
			           FROM pg_class c
			           JOIN pg_namespace n ON n.oid = c.relnamespace
			           WHERE n.nspname = current_schema() AND c.relname = 'projects'
			           LIMIT 1
			       ), FALSE)
			FROM pg_roles r WHERE r.rolname = current_user
		`).Scan(&roleName, &isSuper, &bypassRLS, &ownsTables); err != nil {
			appPool.Close()
			return fmt.Errorf("verify BAOAN_APP_DATABASE_URL role: %w", err)
		}
		if isSuper || bypassRLS || ownsTables {
			appPool.Close()
			slog.Warn("BAOAN_APP_DATABASE_URL uses a SUPERUSER, BYPASSRLS, or table-owner role — PostgreSQL RLS cannot be enforced on this role", "role", roleName, "super", isSuper, "bypass_rls", bypassRLS, "table_owner", ownsTables)
			return nil
		}
		s.appPool = appPool
		s.rlsRoleName = roleName
		s.rlsActive = true
		return nil
	}

	// Case 2: Zero-config self-hosted mode — automatically provision an unprivileged
	// NOSUPERUSER NOBYPASSRLS login role when the primary DB role has CREATEROLE / SUPERUSER.
	var (
		currentUser   string
		currentDB     string
		currentSchema string
		isSuper       bool
		canCreateRole bool
	)
	if err := s.Pool.QueryRow(ctx, `
		SELECT current_user, current_database(), current_schema(), r.rolsuper, r.rolcreaterole
		FROM pg_roles r WHERE r.rolname = current_user
	`).Scan(&currentUser, &currentDB, &currentSchema, &isSuper, &canCreateRole); err != nil {
		return fmt.Errorf("inspect postgres role capabilities: %w", err)
	}

	if !isSuper && !canCreateRole {
		slog.Warn("PostgreSQL user lacks CREATEROLE and BAOAN_APP_DATABASE_URL is unset — RLS policies installed but queries run as primary role; configure BAOAN_APP_DATABASE_URL with a NOBYPASSRLS role to enforce DB-level RLS", "role", currentUser)
		return nil
	}

	roleName := "baoan_app"
	if currentSchema != "" && currentSchema != "public" {
		// Isolated schema (e.g. parallel test schemas): dedicate a non-conflicting role per schema.
		roleName = "baoan_app_" + sanitizePGIdent(currentSchema)
	}

	// Derive deterministic per-role password from the DB's private signing secret so concurrent
	// Baoan replicas sharing the same Postgres DB authenticate cleanly with zero password races.
	pwMac := hmac.New(sha256.New, secret)
	pwMac.Write([]byte("baoan:app-role-password:v1:" + roleName))
	rolePassword := hex.EncodeToString(pwMac.Sum(nil))

	if err := s.provisionAppRole(ctx, roleName, rolePassword, currentDB, currentSchema); err != nil {
		slog.Warn("failed to provision automatic unprivileged baoan_app role — continuing with primary pool (set BAOAN_APP_DATABASE_URL to enforce DB-level RLS)", "role", roleName, "err", err)
		return nil
	}

	appURL, err := replaceDatabaseCredentials(primaryDatabaseURL, roleName, rolePassword)
	if err != nil {
		return fmt.Errorf("derive app database URL: %w", err)
	}
	appPool, err := openPoolWithRetries(ctx, appURL)
	if err != nil {
		return fmt.Errorf("connect as unprivileged role %s: %w", roleName, err)
	}
	var verifiedSuper, verifiedBypass, verifiedOwner bool
	if err := appPool.QueryRow(ctx, `
		SELECT r.rolsuper,
		       r.rolbypassrls,
		       COALESCE((
		           SELECT pg_has_role(current_user, c.relowner, 'MEMBER')
		           FROM pg_class c
		           JOIN pg_namespace n ON n.oid = c.relnamespace
		           WHERE n.nspname = current_schema() AND c.relname = 'projects'
		           LIMIT 1
		       ), FALSE)
		FROM pg_roles r WHERE r.rolname = current_user
	`).Scan(&verifiedSuper, &verifiedBypass, &verifiedOwner); err != nil {
		appPool.Close()
		return fmt.Errorf("verify app role %s: %w", roleName, err)
	}
	if verifiedSuper || verifiedBypass || verifiedOwner {
		appPool.Close()
		return fmt.Errorf("refusing to activate RLS on privileged/table-owner role %s", roleName)
	}

	s.appPool = appPool
	s.rlsRoleName = roleName
	s.rlsActive = true
	return nil
}

func (s *Store) provisionAppRole(ctx context.Context, roleName, password, dbName, schemaName string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtext($1))`, "baoan_rls_role:"+roleName); err != nil {
		return err
	}

	qRole := pgx.Identifier{roleName}.Sanitize()
	qDB := pgx.Identifier{dbName}.Sanitize()
	qSchema := pgx.Identifier{schemaName}.Sanitize()
	qPass := quotePGLiteral(password)

	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_roles WHERE rolname = $1)`, roleName).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %s`, qRole, qPass)); err != nil {
			return err
		}
	} else {
		if _, err := tx.Exec(ctx, fmt.Sprintf(`ALTER ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD %s`, qRole, qPass)); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(ctx, fmt.Sprintf(`GRANT CONNECT ON DATABASE %s TO %s`, qDB, qRole)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`GRANT USAGE ON SCHEMA %s TO %s`, qSchema, qRole)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`REVOKE ALL ON TABLE %s._baoan_rls_config FROM %s`, qSchema, qRole)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`REVOKE ALL ON TABLE %s.schema_migrations FROM %s`, qSchema, qRole)); err != nil {
		return err
	}

	tableList := make([]string, 0, len(rlsAppTables))
	for _, tbl := range rlsAppTables {
		tableList = append(tableList, pgx.Identifier{schemaName, tbl}.Sanitize())
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE %s TO %s`, strings.Join(tableList, ", "), qRole)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`GRANT USAGE, SELECT ON SEQUENCE %s.jobs_id_seq TO %s`, qSchema, qRole)); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, fmt.Sprintf(`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %s TO %s`, qSchema, qRole)); err != nil {
		return err
	}

	return tx.Commit(ctx)
}

// CleanupIsolatedRLSRole revokes schema/database grants and drops an isolated test RLS role.
// No-op for the shared production "baoan_app" role.
func (s *Store) CleanupIsolatedRLSRole(ctx context.Context) {
	if s == nil || s.Pool == nil || s.rlsRoleName == "" || s.rlsRoleName == "baoan_app" {
		return
	}
	if s.appPool != nil {
		s.appPool.Close()
		s.appPool = nil
		s.rlsActive = false
	}
	var currentDB string
	if err := s.Pool.QueryRow(ctx, `SELECT current_database()`).Scan(&currentDB); err != nil {
		return
	}
	qRole := pgx.Identifier{s.rlsRoleName}.Sanitize()
	qDB := pgx.Identifier{currentDB}.Sanitize()
	_, _ = s.Pool.Exec(ctx, fmt.Sprintf(`REVOKE ALL ON DATABASE %s FROM %s`, qDB, qRole))
	_, _ = s.Pool.Exec(ctx, fmt.Sprintf(`DROP OWNED BY %s`, qRole))
	_, _ = s.Pool.Exec(ctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, qRole))
}

func sanitizePGIdent(in string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(in) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() > 48 {
		return b.String()[:48]
	}
	return b.String()
}

func quotePGLiteral(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func replaceDatabaseCredentials(rawURL, user, pass string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	u.User = url.UserPassword(user, pass)
	return u.String(), nil
}
