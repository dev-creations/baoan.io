package store_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/store"
	"github.com/dev-creations/baoan.io/internal/vault"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestPostgresRLSDirectSQLIsolationAndPenetration bypasses Go's HTTP/RBAC layer completely and
// executes raw SQL directly on the unprivileged baoan_app pool to prove PostgreSQL enforces
// project RBAC, MCP zero-secret-read, service-token/agent-session scoping, HMAC tamper-proofing,
// personal credential isolation, and audit-log immutability at the database engine level.
func TestPostgresRLSDirectSQLIsolationAndPenetration(t *testing.T) {
	st := openIsolatedTestStore(t)
	ctx := context.Background()

	if !st.RLSEnabled() || st.AppPool() == nil {
		t.Fatalf("expected PostgreSQL RLS enforcement to be active on test DB (rls_enabled=%v, role=%q)", st.RLSEnabled(), st.RLSRoleName())
	}

	appPool := st.AppPool()

	// Helper to run raw SQL inside an appPool transaction with a signed (or raw) baoan.ctx.
	withRawCtx := func(t *testing.T, rawCtx string, fn func(tx pgx.Tx)) {
		t.Helper()
		tx, err := appPool.Begin(ctx)
		if err != nil {
			t.Fatalf("appPool.Begin: %v", err)
		}
		defer tx.Rollback(ctx)
		if rawCtx != "" {
			if _, err := tx.Exec(ctx, `SELECT set_config('baoan.ctx', $1, true)`, rawCtx); err != nil {
				t.Fatalf("set_config baoan.ctx: %v", err)
			}
		}
		fn(tx)
	}
	withActor := func(t *testing.T, actor store.RLSActor, fn func(tx pgx.Tx)) {
		t.Helper()
		signed, err := st.SignRLSContext(actor)
		if err != nil {
			t.Fatalf("SignRLSContext: %v", err)
		}
		withRawCtx(t, signed, fn)
	}

	// 1. Verify unprivileged role attributes, FORCE RLS on all 28 tables, and inaccessible private config.
	t.Run("RolePrivilegesAndTableEnforcement", func(t *testing.T) {
		var roleName string
		var isSuper, bypassRLS, createRole, createDB bool
		if err := appPool.QueryRow(ctx, `
			SELECT current_user, rolsuper, rolbypassrls, rolcreaterole, rolcreatedb
			FROM pg_roles WHERE rolname = current_user
		`).Scan(&roleName, &isSuper, &bypassRLS, &createRole, &createDB); err != nil {
			t.Fatalf("inspect app role: %v", err)
		}
		if isSuper || bypassRLS || createRole || createDB {
			t.Fatalf("app role %q must be unprivileged (super=%v bypassrls=%v createrole=%v createdb=%v)", roleName, isSuper, bypassRLS, createRole, createDB)
		}

		// baoan_app MUST NOT be able to read _baoan_rls_config or schema_migrations or escalate role.
		var dummy []byte
		if err := appPool.QueryRow(ctx, `SELECT signing_key FROM _baoan_rls_config WHERE id = 1`).Scan(&dummy); err == nil {
			t.Fatalf("CRITICAL: unprivileged role %q could read _baoan_rls_config!", roleName)
		}
		var ver string
		if err := appPool.QueryRow(ctx, `SELECT version FROM schema_migrations LIMIT 1`).Scan(&ver); err == nil {
			t.Fatalf("unprivileged role %q should not have access to schema_migrations", roleName)
		}
		if _, err := appPool.Exec(ctx, `SET ROLE baoan`); err == nil {
			t.Fatalf("CRITICAL: unprivileged role %q could SET ROLE baoan!", roleName)
		}

		// All 28 application tables must have ENABLE ROW LEVEL SECURITY, and app role must not own them.
		var rlsTableCount int
		if err := st.Pool.QueryRow(ctx, `
			SELECT COUNT(*)
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = current_schema()
			  AND c.relkind = 'r'
			  AND c.relname NOT IN ('_baoan_rls_config', 'schema_migrations')
			  AND c.relrowsecurity = TRUE
		`).Scan(&rlsTableCount); err != nil {
			t.Fatalf("inspect pg_class RLS flags: %v", err)
		}
		if rlsTableCount != 28 {
			t.Fatalf("expected all 28 application tables to have ENABLE RLS, got %d", rlsTableCount)
		}
		var ownsTables bool
		if err := appPool.QueryRow(ctx, `
			SELECT COALESCE(pg_has_role(current_user, c.relowner, 'MEMBER'), FALSE)
			FROM pg_class c
			JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = current_schema() AND c.relname = 'projects'
		`).Scan(&ownsTables); err != nil || ownsTables {
			t.Fatalf("app role %q must NOT be a member of the table owner role (owns=%v, err=%v)", roleName, ownsTables, err)
		}
	})

	// Seed test fixtures via standard services (with system/pool privileges).
	masterKey, err := crypto.GenerateKey()
	if err != nil {
		t.Fatalf("generate master key: %v", err)
	}
	cipher, err := crypto.NewCipher(masterKey)
	if err != nil {
		t.Fatalf("new cipher: %v", err)
	}
	authSvc := auth.NewService(st, &config.Config{MasterKey: masterKey})
	vaultSvc := vault.NewService(st, cipher)

	orgOwner, err := authSvc.SetupInitialAdmin(ctx, "owner@rls.test", "Org Owner", "OwnerPass123!")
	if err != nil {
		t.Fatalf("SetupInitialAdmin: %v", err)
	}
	editorUser, err := authSvc.CreateUser(ctx, "editor@rls.test", "Proj Editor", "EditorPass123!", "member", nil)
	if err != nil {
		t.Fatalf("CreateUser editor: %v", err)
	}
	viewerUser, err := authSvc.CreateUser(ctx, "viewer@rls.test", "Proj Viewer", "ViewerPass123!", "member", nil)
	if err != nil {
		t.Fatalf("CreateUser viewer: %v", err)
	}
	projOwnerUser, err := authSvc.CreateUser(ctx, "projowner@rls.test", "Proj Owner", "ProjOwner123!", "member", nil)
	if err != nil {
		t.Fatalf("CreateUser projowner: %v", err)
	}

	projA, err := vaultSvc.CreateProject(ctx, "Project Alpha", "project-alpha", "Alpha", orgOwner.ID)
	if err != nil {
		t.Fatalf("CreateProject A: %v", err)
	}
	projB, err := vaultSvc.CreateProject(ctx, "Project Beta", "project-beta", "Beta", orgOwner.ID)
	if err != nil {
		t.Fatalf("CreateProject B: %v", err)
	}

	if _, err := authSvc.UpsertProjectMember(ctx, projA.ID, editorUser.Email, "editor", "owner"); err != nil {
		t.Fatalf("add editor to projA: %v", err)
	}
	if _, err := authSvc.UpsertProjectMember(ctx, projA.ID, viewerUser.Email, "viewer", "owner"); err != nil {
		t.Fatalf("add viewer to projA: %v", err)
	}
	if _, err := authSvc.UpsertProjectMember(ctx, projA.ID, projOwnerUser.Email, "owner", "owner"); err != nil {
		t.Fatalf("add projOwner to projA: %v", err)
	}

	stagingA, err := vaultSvc.ResolveEnvironment(ctx, projA.ID, "staging")
	if err != nil {
		t.Fatalf("resolve projA staging: %v", err)
	}
	prodA, err := vaultSvc.ResolveEnvironment(ctx, projA.ID, "production")
	if err != nil {
		t.Fatalf("resolve projA production: %v", err)
	}
	prodB, err := vaultSvc.ResolveEnvironment(ctx, projB.ID, "production")
	if err != nil {
		t.Fatalf("resolve projB production: %v", err)
	}

	secAStaging, err := vaultSvc.UpsertSecret(ctx, projA.ID, stagingA.ID, "/", "STAGING_API_KEY", "stg-secret-value-111", "", "init", orgOwner.Email)
	if err != nil {
		t.Fatalf("upsert projA staging secret: %v", err)
	}
	secAProd, err := vaultSvc.UpsertSecret(ctx, projA.ID, prodA.ID, "/", "PROD_STRIPE_KEY", "prod-secret-value-222", "", "init", orgOwner.Email)
	if err != nil {
		t.Fatalf("upsert projA prod secret: %v", err)
	}
	secBProd, err := vaultSvc.UpsertSecret(ctx, projB.ID, prodB.ID, "/", "BETA_MASTER_KEY", "beta-secret-value-333", "", "init", orgOwner.Email)
	if err != nil {
		t.Fatalf("upsert projB prod secret: %v", err)
	}
	if secAStaging.ValueHash == "" || secAProd.ValueHash == "" || secBProd.ValueHash == "" {
		t.Fatalf("expected keyed value_hash to be persisted on secrets")
	}

	// Seed audit logs, MCP token, browser session, and password reset token for isolation tests.
	st.WriteAudit(ctx, "user", orgOwner.ID, orgOwner.Email, "secret.upsert", "secret", secAProd.ID, &projA.ID, map[string]any{"env": "production"}, "")
	st.WriteAudit(ctx, "user", orgOwner.ID, orgOwner.Email, "secret.upsert", "secret", secBProd.ID, &projB.ID, map[string]any{"env": "production"}, "")
	st.WriteAudit(ctx, "user", orgOwner.ID, orgOwner.Email, "settings.global.update", "global_settings", "default", nil, nil, "")

	if _, _, err := authSvc.CreateMCPToken(ctx, editorUser.ID, "Editor MCP", []string{auth.MCPScopeRead}, nil, nil, 7); err != nil {
		t.Fatalf("CreateMCPToken for editor: %v", err)
	}
	if _, _, err := authSvc.CreateSession(ctx, editorUser.ID); err != nil {
		t.Fatalf("CreateSession for editor: %v", err)
	}
	if _, _, _, err := authSvc.CreatePasswordReset(ctx, editorUser.Email, time.Hour); err != nil {
		t.Fatalf("CreatePasswordReset for editor: %v", err)
	}

	// 2. Fail-closed verification: missing, forged, tampered, and expired baoan.ctx MUST return 0 rows.
	t.Run("FailClosedOnMissingForgedTamperedExpiredContext", func(t *testing.T) {
		forgedPayload := base64.StdEncoding.EncodeToString([]byte(`{"actor_type":"system","exp":9999999999}`))
		forgedCtx := forgedPayload + "." + strings.Repeat("a", 64)

		validEditorSigned, err := st.SignRLSContext(store.RLSActor{
			ActorType: "user", UserID: editorUser.ID, UserRole: "member",
		})
		if err != nil {
			t.Fatalf("sign valid editor: %v", err)
		}
		validSig := strings.Split(validEditorSigned, ".")[1]
		swappedOwnerPayload := base64.StdEncoding.EncodeToString([]byte(`{"actor_type":"user","user_id":"` + orgOwner.ID + `","user_role":"owner","exp":9999999999}`))
		tamperedCtx := swappedOwnerPayload + "." + validSig

		expiredCtx, err := st.SignRLSContext(store.RLSActor{
			ActorType: "system",
			Exp:       time.Now().UTC().Add(-30 * time.Second).Unix(),
		})
		if err != nil {
			t.Fatalf("sign expired system ctx: %v", err)
		}

		cases := []struct {
			name string
			raw  string
		}{
			{"missing", ""},
			{"forged_system", forgedCtx},
			{"tampered_payload_with_real_sig", tamperedCtx},
			{"expired_system_signature", expiredCtx},
		}
		for _, tc := range cases {
			withRawCtx(t, tc.raw, func(tx pgx.Tx) {
				for _, tbl := range []string{"projects", "secrets", "secret_versions", "users", "audit_logs", "mcp_tokens", "sessions"} {
					var cnt int
					if err := tx.QueryRow(ctx, "SELECT COUNT(*) FROM "+tbl).Scan(&cnt); err != nil {
						t.Fatalf("[%s] query %s failed: %v", tc.name, tbl, err)
					}
					if cnt != 0 {
						t.Fatalf("CRITICAL [%s]: expected 0 rows from %s, got %d", tc.name, tbl, cnt)
					}
				}
			})
		}
	})

	// 3. Project RBAC Isolation (Editor, Viewer, Project Owner).
	t.Run("ProjectRBACDirectSQL", func(t *testing.T) {
		// Editor on ProjA sees ONLY ProjA, cannot update/delete ProjA, cannot write into ProjB.
		withActor(t, store.RLSActor{ActorType: "user", UserID: editorUser.ID, UserRole: "member"}, func(tx pgx.Tx) {
			var projCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM projects`).Scan(&projCount); err != nil || projCount != 1 {
				t.Fatalf("editor expected 1 visible project, got (%d, %v)", projCount, err)
			}
			var secCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM secrets`).Scan(&secCount); err != nil || secCount != 2 {
				t.Fatalf("editor expected 2 visible secrets (projA only), got (%d, %v)", secCount, err)
			}
			var verCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM secret_versions`).Scan(&verCount); err != nil || verCount != 2 {
				t.Fatalf("editor expected 2 visible secret_versions (projA only), got (%d, %v)", verCount, err)
			}
			// Editor cannot UPDATE or DELETE projects.
			tag, err := tx.Exec(ctx, `UPDATE projects SET name = 'Pwned' WHERE id = $1`, projA.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("editor should affect 0 rows on UPDATE projects, got (%d, %v)", tag.RowsAffected(), err)
			}
			tag, err = tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, projA.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("editor should affect 0 rows on DELETE projects, got (%d, %v)", tag.RowsAffected(), err)
			}
			// Editor cannot INSERT a secret into ProjB (RLS policy violation).
			if _, err := tx.Exec(ctx, `
				INSERT INTO secrets(id, project_id, environment_id, folder_path, key, current_version)
				VALUES($1, $2, $3, '/', 'CROSS_PROJECT_INJECTION', 1)
			`, uuid.NewString(), projB.ID, prodB.ID); err == nil {
				t.Fatalf("CRITICAL: editor was able to INSERT secret into unauthorized Project B!")
			}
		})

		// Viewer on ProjA can read ProjA secrets, but cannot INSERT or DELETE secrets in ProjA.
		withActor(t, store.RLSActor{ActorType: "user", UserID: viewerUser.ID, UserRole: "member"}, func(tx pgx.Tx) {
			var secCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM secrets`).Scan(&secCount); err != nil || secCount != 2 {
				t.Fatalf("viewer expected 2 visible secrets in projA, got (%d, %v)", secCount, err)
			}
			tag, err := tx.Exec(ctx, `DELETE FROM secrets WHERE id = $1`, secAProd.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("viewer should affect 0 rows on DELETE secrets, got (%d, %v)", tag.RowsAffected(), err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO secrets(id, project_id, environment_id, folder_path, key, current_version)
				VALUES($1, $2, $3, '/', 'VIEWER_WRITE_ATTEMPT', 1)
			`, uuid.NewString(), projA.ID, prodA.ID); err == nil {
				t.Fatalf("CRITICAL: viewer was able to INSERT secret into Project A!")
			}
		})

		// Project Owner on ProjA CAN update/delete ProjA (rolled back by withActor), but CANNOT touch ProjB.
		withActor(t, store.RLSActor{ActorType: "user", UserID: projOwnerUser.ID, UserRole: "member"}, func(tx pgx.Tx) {
			tag, err := tx.Exec(ctx, `UPDATE projects SET name = 'Owner Renamed' WHERE id = $1`, projA.ID)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("project owner expected 1 row updated on projA, got (%d, %v)", tag.RowsAffected(), err)
			}
			tag, err = tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, projB.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("project owner should affect 0 rows deleting projB, got (%d, %v)", tag.RowsAffected(), err)
			}
			tag, err = tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, projA.ID)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("project owner expected 1 row deleted on projA, got (%d, %v)", tag.RowsAffected(), err)
			}
		})
	})

	// 4. DB-Enforced Zero-Secret-Read for MCP (even when owned by Organization Owner!).
	t.Run("MCPZeroSecretReadEnforcedInPostgres", func(t *testing.T) {
		mcpActor := store.RLSActor{
			ActorType:  "mcp_token",
			UserID:     orgOwner.ID,
			UserRole:   "owner",
			ProjectIDs: []string{projA.ID},
			Scopes:     []string{auth.MCPScopeRead, auth.MCPScopeSecretsWrite},
		}
		withActor(t, mcpActor, func(tx pgx.Tx) {
			// ZERO rows from secret_versions even for Org Owner's MCP token!
			var verCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM secret_versions`).Scan(&verCount); err != nil {
				t.Fatalf("mcp SELECT secret_versions failed: %v", err)
			}
			if verCount != 0 {
				t.Fatalf("CRITICAL: MCP token saw %d rows in secret_versions (must be strictly 0!)", verCount)
			}
			// Cannot exfiltrate ciphertext via DELETE ... RETURNING either!
			rows, err := tx.Query(ctx, `DELETE FROM secret_versions RETURNING ciphertext`)
			if err != nil {
				t.Fatalf("mcp DELETE RETURNING secret_versions error: %v", err)
			}
			exfiltrated := 0
			for rows.Next() {
				exfiltrated++
			}
			rows.Close()
			if exfiltrated != 0 {
				t.Fatalf("CRITICAL: MCP token exfiltrated %d secret_versions via DELETE RETURNING!", exfiltrated)
			}

			// Metadata + value_hash on secrets IS visible strictly for allowed ProjectIDs ([projA]).
			var metaCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM secrets WHERE value_hash <> ''`).Scan(&metaCount); err != nil || metaCount != 2 {
				t.Fatalf("mcp expected 2 metadata rows with value_hash in projA, got (%d, %v)", metaCount, err)
			}

			// Project-restricted Org Owner MCP token MUST NOT see ProjB or org-wide audit logs.
			var auditCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&auditCount); err != nil || auditCount != 1 {
				t.Fatalf("project-restricted MCP token expected 1 audit row (projA only), got (%d, %v)", auditCount, err)
			}

			// MCP token CANNOT delete projects even when owned by Org Owner!
			tag, err := tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, projA.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("MCP token should affect 0 rows on DELETE projects, got (%d, %v)", tag.RowsAffected(), err)
			}

			// Write-only INSERT into secret_versions succeeds for authorized ProjA...
			if _, err := tx.Exec(ctx, `
				INSERT INTO secret_versions(id, secret_id, version, ciphertext, nonce, key_version, comment, created_by)
				VALUES($1, $2, 99, '\xdeadbeef'::bytea, '\x0102030405060708090a0b0c'::bytea, 1, 'mcp write-only', 'mcp:test')
			`, uuid.NewString(), secAProd.ID); err != nil {
				t.Fatalf("MCP token with secrets:write should be able to INSERT secret_versions for projA: %v", err)
			}
			// ...and FAILS for unauthorized ProjB!
			if _, err := tx.Exec(ctx, `
				INSERT INTO secret_versions(id, secret_id, version, ciphertext, nonce, key_version, comment, created_by)
				VALUES($1, $2, 99, '\xdeadbeef'::bytea, '\x0102030405060708090a0b0c'::bytea, 1, 'cross-project', 'mcp:test')
			`, uuid.NewString(), secBProd.ID); err == nil {
				t.Fatalf("CRITICAL: project-restricted MCP token inserted secret_version into unauthorized ProjB!")
			}
		})

		// Read-only MCP token (without secrets:write) cannot INSERT into secrets or secret_versions.
		withActor(t, store.RLSActor{
			ActorType:  "mcp_token",
			UserID:     orgOwner.ID,
			UserRole:   "owner",
			ProjectIDs: []string{projA.ID},
			Scopes:     []string{auth.MCPScopeRead},
		}, func(tx pgx.Tx) {
			if _, err := tx.Exec(ctx, `
				INSERT INTO secrets(id, project_id, environment_id, folder_path, key, current_version)
				VALUES($1, $2, $3, '/', 'MCP_READONLY_WRITE', 1)
			`, uuid.NewString(), projA.ID, prodA.ID); err == nil {
				t.Fatalf("CRITICAL: read-only MCP token inserted into secrets!")
			}
		})
	})

	// 5. Service Token Project + Environment + Scope Isolation.
	t.Run("ServiceTokenEnvAndScopeIsolation", func(t *testing.T) {
		withActor(t, store.RLSActor{
			ActorType: "service_token",
			ProjectID: projA.ID,
			Envs:      []string{"staging"},
			Scopes:    []string{"secrets:read"},
		}, func(tx pgx.Tx) {
			var keys []string
			rows, err := tx.Query(ctx, `SELECT key FROM secrets ORDER BY key`)
			if err != nil {
				t.Fatalf("service_token SELECT secrets: %v", err)
			}
			for rows.Next() {
				var k string
				_ = rows.Scan(&k)
				keys = append(keys, k)
			}
			rows.Close()
			if len(keys) != 1 || keys[0] != "STAGING_API_KEY" {
				t.Fatalf("staging service_token expected ONLY [STAGING_API_KEY], got %v", keys)
			}

			var verCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM secret_versions`).Scan(&verCount); err != nil || verCount != 1 {
				t.Fatalf("staging service_token expected 1 secret_version, got (%d, %v)", verCount, err)
			}
			var auditCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&auditCount); err != nil || auditCount != 0 {
				t.Fatalf("service_token without audit:read expected 0 audit_logs, got (%d, %v)", auditCount, err)
			}
			tag, err := tx.Exec(ctx, `DELETE FROM projects WHERE id = $1`, projA.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("service_token should affect 0 rows on DELETE projects, got (%d, %v)", tag.RowsAffected(), err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO secrets(id, project_id, environment_id, folder_path, key, current_version)
				VALUES($1, $2, $3, '/', 'SVC_READONLY_WRITE', 1)
			`, uuid.NewString(), projA.ID, stagingA.ID); err == nil {
				t.Fatalf("CRITICAL: read-only service_token inserted into secrets!")
			}
		})
	})

	// 6. Agent Vault Session Strict (Project, Environment) Read-Only Isolation.
	t.Run("AgentSessionEnvIsolation", func(t *testing.T) {
		withActor(t, store.RLSActor{
			ActorType: "agent_session",
			ProjectID: projA.ID,
			EnvID:     prodA.ID,
		}, func(tx pgx.Tx) {
			var keys []string
			rows, err := tx.Query(ctx, `SELECT key FROM secrets ORDER BY key`)
			if err != nil {
				t.Fatalf("agent_session SELECT secrets: %v", err)
			}
			for rows.Next() {
				var k string
				_ = rows.Scan(&k)
				keys = append(keys, k)
			}
			rows.Close()
			if len(keys) != 1 || keys[0] != "PROD_STRIPE_KEY" {
				t.Fatalf("agent_session expected ONLY [PROD_STRIPE_KEY], got %v", keys)
			}
			var verCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM secret_versions`).Scan(&verCount); err != nil || verCount != 1 {
				t.Fatalf("agent_session expected 1 secret_version, got (%d, %v)", verCount, err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO secrets(id, project_id, environment_id, folder_path, key, current_version)
				VALUES($1, $2, $3, '/', 'AGENT_WRITE_ATTEMPT', 1)
			`, uuid.NewString(), projA.ID, prodA.ID); err == nil {
				t.Fatalf("CRITICAL: agent_session inserted into secrets!")
			}
		})
	})

	// 7. Audit Log Immutability & Personal Credential Isolation (Even vs Org Owner!).
	t.Run("AuditImmutabilityAndPersonalCredentialIsolation", func(t *testing.T) {
		withActor(t, store.RLSActor{ActorType: "user", UserID: orgOwner.ID, UserRole: "owner"}, func(tx pgx.Tx) {
			// Org Owner can read all 3 audit logs...
			var auditCount int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM audit_logs`).Scan(&auditCount); err != nil || auditCount < 3 {
				t.Fatalf("org owner expected >=3 audit_logs, got (%d, %v)", auditCount, err)
			}
			// ...but CANNOT modify or delete ANY audit log row!
			tag, err := tx.Exec(ctx, `UPDATE audit_logs SET action = 'tampered'`)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("CRITICAL: org owner updated %d audit_logs rows (must be 0!)", tag.RowsAffected())
			}
			tag, err = tx.Exec(ctx, `DELETE FROM audit_logs`)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("CRITICAL: org owner deleted %d audit_logs rows (must be 0!)", tag.RowsAffected())
			}

			// Even Org Owner CANNOT read another user's MCP tokens, sessions, or password reset tokens!
			var otherMCP, otherSessions, resetTokens int
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM mcp_tokens WHERE user_id = $1`, editorUser.ID).Scan(&otherMCP); err != nil || otherMCP != 0 {
				t.Fatalf("CRITICAL: org owner saw %d of editorUser's mcp_tokens!", otherMCP)
			}
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM sessions WHERE user_id = $1`, editorUser.ID).Scan(&otherSessions); err != nil || otherSessions != 0 {
				t.Fatalf("CRITICAL: org owner saw %d of editorUser's sessions!", otherSessions)
			}
			if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM password_reset_tokens`).Scan(&resetTokens); err != nil || resetTokens != 0 {
				t.Fatalf("CRITICAL: org owner saw %d password_reset_tokens (must be system-only!)", resetTokens)
			}
		})
	})

	// 8. Role Self-Escalation & Admin-to-Owner Privilege Escalation Blocked in PostgreSQL!
	t.Run("RoleEscalationBlockedInPostgres", func(t *testing.T) {
		orgAdminUser, err := authSvc.CreateUser(ctx, "orgadmin@rls.test", "Org Admin", "OrgAdmin123!", "admin", nil)
		if err != nil {
			t.Fatalf("CreateUser orgAdmin: %v", err)
		}

		// Member can update own display name...
		withActor(t, store.RLSActor{ActorType: "user", UserID: editorUser.ID, UserRole: "member"}, func(tx pgx.Tx) {
			tag, err := tx.Exec(ctx, `UPDATE users SET name = 'Legit Rename' WHERE id = $1`, editorUser.ID)
			if err != nil || tag.RowsAffected() != 1 {
				t.Fatalf("member should be able to rename self, got (%d, %v)", tag.RowsAffected(), err)
			}
			// ...but CANNOT escalate own role to owner/admin in raw SQL!
			if _, err := tx.Exec(ctx, `UPDATE users SET role = 'owner' WHERE id = $1`, editorUser.ID); err == nil {
				t.Fatalf("CRITICAL: member escalated own role to 'owner' via raw SQL!")
			}
		})

		// Org Admin (non-owner) cannot self-promote to owner, delete orgOwner, invite owners, or assign/remove project owners!
		withActor(t, store.RLSActor{ActorType: "user", UserID: orgAdminUser.ID, UserRole: "admin"}, func(tx pgx.Tx) {
			if _, err := tx.Exec(ctx, `UPDATE users SET role = 'owner' WHERE id = $1`, orgAdminUser.ID); err == nil {
				t.Fatalf("CRITICAL: org admin escalated self to 'owner' via raw SQL!")
			}
		})
		withActor(t, store.RLSActor{ActorType: "user", UserID: orgAdminUser.ID, UserRole: "admin"}, func(tx pgx.Tx) {
			tag, err := tx.Exec(ctx, `DELETE FROM users WHERE id = $1`, orgOwner.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("CRITICAL: org admin deleted org owner (rows=%d, err=%v)", tag.RowsAffected(), err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO user_invites(id, email, name, role, token_hash, expires_at)
				VALUES($1, 'evil@rls.test', 'Evil', 'owner', 'hash123', NOW() + INTERVAL '1 hour')
			`, uuid.NewString()); err == nil {
				t.Fatalf("CRITICAL: org admin created an 'owner' invite via raw SQL!")
			}
		})
		withActor(t, store.RLSActor{ActorType: "user", UserID: orgAdminUser.ID, UserRole: "admin"}, func(tx pgx.Tx) {
			tag, err := tx.Exec(ctx, `DELETE FROM project_members WHERE project_id = $1 AND user_id = $2`, projA.ID, projOwnerUser.ID)
			if err != nil || tag.RowsAffected() != 0 {
				t.Fatalf("CRITICAL: non-owner org admin removed project owner (rows=%d, err=%v)", tag.RowsAffected(), err)
			}
			if _, err := tx.Exec(ctx, `
				INSERT INTO project_members(project_id, user_id, role)
				VALUES($1, $2, 'owner')
			`, projA.ID, orgAdminUser.ID); err == nil {
				t.Fatalf("CRITICAL: non-owner org admin granted themselves project 'owner' via raw SQL!")
			}
		})
	})

	// 9. Legacy secret value_hash backfill restores accurate MCP drift fingerprints.
	t.Run("BackfillLegacySecretValueHashes", func(t *testing.T) {
		origHash := secAProd.ValueHash
		if _, err := st.Pool.Exec(ctx, `UPDATE secrets SET value_hash = '' WHERE id = $1`, secAProd.ID); err != nil {
			t.Fatalf("clear value_hash: %v", err)
		}
		filled, err := vaultSvc.BackfillSecretValueHashes(ctx)
		if err != nil {
			t.Fatalf("BackfillSecretValueHashes failed: %v", err)
		}
		if filled != 1 {
			t.Fatalf("expected 1 backfilled secret, got %d", filled)
		}
		var restored string
		if err := st.Pool.QueryRow(ctx, `SELECT value_hash FROM secrets WHERE id = $1`, secAProd.ID).Scan(&restored); err != nil {
			t.Fatalf("read restored value_hash: %v", err)
		}
		if restored != origHash {
			t.Fatalf("expected restored value_hash %q, got %q", origHash, restored)
		}
	})
}

// TestPostgresRLSNonSuperuserManagedPostgresCompatibility simulates a managed PostgreSQL
// provider (such as AWS RDS, Cloud SQL, or Neon) where neither the primary migration/owner role
// nor the explicit BAOAN_APP_DATABASE_URL role is a SUPERUSER or holds CREATEROLE/BYPASSRLS.
func TestPostgresRLSNonSuperuserManagedPostgresCompatibility(t *testing.T) {
	baseURL := strings.TrimSpace(os.Getenv("BAOAN_TEST_DATABASE_URL"))
	if baseURL == "" {
		t.Skip("BAOAN_TEST_DATABASE_URL not set; skipping managed Postgres RLS compatibility test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var randBytes [5]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	suffix := hex.EncodeToString(randBytes[:])
	schema := "baoan_mgr_" + suffix
	ownerRole := "baoan_owner_" + suffix
	appRole := "baoan_rlsapp_" + suffix
	pw := "MgrTestPass_" + suffix

	adminPool, err := pgxpool.New(ctx, baseURL)
	if err != nil {
		t.Fatalf("connect admin postgres: %v", err)
	}
	var currentDB string
	if err := adminPool.QueryRow(ctx, `SELECT current_database()`).Scan(&currentDB); err != nil {
		adminPool.Close()
		t.Fatalf("current_database: %v", err)
	}

	cleanup := func() {
		cctx, ccancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer ccancel()
		_, _ = adminPool.Exec(cctx, fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE`, schema))
		for _, r := range []string{appRole, ownerRole} {
			_, _ = adminPool.Exec(cctx, fmt.Sprintf(`REVOKE ALL ON DATABASE %s FROM %s`, pgx.Identifier{currentDB}.Sanitize(), pgx.Identifier{r}.Sanitize()))
			_, _ = adminPool.Exec(cctx, fmt.Sprintf(`DROP OWNED BY %s`, pgx.Identifier{r}.Sanitize()))
			_, _ = adminPool.Exec(cctx, fmt.Sprintf(`DROP ROLE IF EXISTS %s`, pgx.Identifier{r}.Sanitize()))
		}
		adminPool.Close()
	}
	t.Cleanup(cleanup)

	// Provision two strictly non-superuser, non-createrole, non-bypassrls roles (owner + unprivileged app).
	for _, stmt := range []string{
		fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '%s'`, ownerRole, pw),
		fmt.Sprintf(`CREATE ROLE %s LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD '%s'`, appRole, pw),
		fmt.Sprintf(`GRANT CONNECT ON DATABASE %s TO %s, %s`, pgx.Identifier{currentDB}.Sanitize(), ownerRole, appRole),
		fmt.Sprintf(`CREATE SCHEMA %s AUTHORIZATION %s`, schema, ownerRole),
	} {
		if _, err := adminPool.Exec(ctx, stmt); err != nil {
			t.Fatalf("setup managed postgres fixture (%s): %v", stmt, err)
		}
	}

	buildURL := func(role string) string {
		u, err := url.Parse(baseURL)
		if err != nil {
			t.Fatalf("parse url: %v", err)
		}
		u.User = url.UserPassword(role, pw)
		q := u.Query()
		q.Set("search_path", schema)
		u.RawQuery = q.Encode()
		return u.String()
	}
	ownerURL := buildURL(ownerRole)
	appURL := buildURL(appRole)

	// First run migrations as non-superuser owner (without app URL yet so tables exist to grant).
	bootStore, err := store.NewWithOptions(ctx, ownerURL, "")
	if err != nil {
		t.Fatalf("managed non-superuser boot failed: %v", err)
	}
	if bootStore.RLSEnabled() {
		bootStore.Close()
		t.Fatalf("expected RLSEnabled=false when non-superuser lacks CREATEROLE and BAOAN_APP_DATABASE_URL is unset")
	}
	// Grant least-privilege DML on schema objects to appRole (as DBA would on RDS/Cloud SQL).
	for _, stmt := range []string{
		fmt.Sprintf(`GRANT USAGE ON SCHEMA %s TO %s`, schema, appRole),
		fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA %s TO %s`, schema, appRole),
		fmt.Sprintf(`REVOKE ALL ON TABLE %s._baoan_rls_config, %s.schema_migrations FROM %s`, schema, schema, appRole),
		fmt.Sprintf(`GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA %s TO %s`, schema, appRole),
		fmt.Sprintf(`GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA %s TO %s`, schema, appRole),
	} {
		if _, err := bootStore.Pool.Exec(ctx, stmt); err != nil {
			bootStore.Close()
			t.Fatalf("grant app role (%s): %v", stmt, err)
		}
	}
	bootStore.Close()

	// Now connect with BOTH non-superuser ownerURL AND explicit BAOAN_APP_DATABASE_URL!
	st, err := store.NewWithOptions(ctx, ownerURL, appURL)
	if err != nil {
		t.Fatalf("store.NewWithOptions on managed non-superuser Postgres failed: %v", err)
	}
	t.Cleanup(st.Close)

	if !st.RLSEnabled() || st.RLSRoleName() != appRole {
		t.Fatalf("expected RLSEnabled=true with role %q, got (%v, %q)", appRole, st.RLSEnabled(), st.RLSRoleName())
	}

	// Verify pre-auth login, setup, project creation, and background job queue all work cleanly on non-superuser owner pool!
	masterKey, _ := crypto.GenerateKey()
	cipher, _ := crypto.NewCipher(masterKey)
	authSvc := auth.NewService(st, &config.Config{MasterKey: masterKey})
	vaultSvc := vault.NewService(st, cipher)

	needsSetup, err := authSvc.NeedsSetup(ctx)
	if err != nil || !needsSetup {
		t.Fatalf("NeedsSetup on non-superuser owner failed: (%v, %v)", needsSetup, err)
	}
	ownerUser, err := authSvc.SetupInitialAdmin(ctx, "rds-owner@example.com", "RDS Owner", "RDSPass123!")
	if err != nil {
		t.Fatalf("SetupInitialAdmin on non-superuser owner failed: %v", err)
	}
	if _, err := authSvc.AuthenticatePassword(ctx, "rds-owner@example.com", "RDSPass123!"); err != nil {
		t.Fatalf("AuthenticatePassword on non-superuser owner failed: %v", err)
	}
	ownerCtx := store.WithRLSActor(ctx, store.RLSActor{ActorType: "user", UserID: ownerUser.ID, UserRole: "owner"})
	proj, err := vaultSvc.CreateProject(ownerCtx, "RDS Project", "rds-project", "", ownerUser.ID)
	if err != nil {
		t.Fatalf("CreateProject via RLS appRole on managed Postgres failed: %v", err)
	}
	if err := st.EnqueueJob(ownerCtx, "sync.run", map[string]string{"sync_id": "rds-1"}); err != nil {
		t.Fatalf("EnqueueJob via RLS appRole failed: %v", err)
	}
	claimed, err := st.ClaimNextJob(ctx)
	if err != nil || claimed == nil {
		t.Fatalf("ClaimNextJob on non-superuser owner failed: (%v, %v)", claimed, err)
	}

	// Verify unprivileged appRole strictly enforces RLS (anonymous sees 0 projects; authenticated owner sees 1).
	var anonCount int
	if err := st.AppPool().QueryRow(ctx, `SELECT COUNT(*) FROM projects`).Scan(&anonCount); err != nil || anonCount != 0 {
		t.Fatalf("CRITICAL: managed Postgres appRole saw %d projects without baoan.ctx (err=%v)", anonCount, err)
	}
	var ownerCount int
	if err := st.DB(ownerCtx).QueryRow(ownerCtx, `SELECT COUNT(*) FROM projects WHERE id = $1`, proj.ID).Scan(&ownerCount); err != nil || ownerCount != 1 {
		t.Fatalf("authenticated owner expected 1 project via appRole, got (%d, %v)", ownerCount, err)
	}
}
