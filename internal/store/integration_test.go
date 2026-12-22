package store_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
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
	"github.com/jackc/pgx/v5/pgxpool"
)

func openIsolatedTestStore(t *testing.T) *store.Store {
	t.Helper()
	baseURL := strings.TrimSpace(os.Getenv("BAOAN_TEST_DATABASE_URL"))
	if baseURL == "" {
		t.Skip("BAOAN_TEST_DATABASE_URL not set; skipping PostgreSQL integration test")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var randBytes [6]byte
	if _, err := rand.Read(randBytes[:]); err != nil {
		t.Fatalf("generate schema suffix: %v", err)
	}
	schema := "baoan_test_" + hex.EncodeToString(randBytes[:])

	adminPool, err := pgxpool.New(ctx, baseURL)
	if err != nil {
		t.Fatalf("connect admin postgres: %v", err)
	}
	if _, err := adminPool.Exec(ctx, fmt.Sprintf(`CREATE SCHEMA %s`, schema)); err != nil {
		adminPool.Close()
		t.Fatalf("create isolated test schema %s: %v", schema, err)
	}

	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		_, _ = adminPool.Exec(dropCtx, fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE`, schema))
		adminPool.Close()
	})

	parsed, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse BAOAN_TEST_DATABASE_URL: %v", err)
	}
	q := parsed.Query()
	q.Set("search_path", schema)
	parsed.RawQuery = q.Encode()

	st, err := store.New(ctx, parsed.String())
	if err != nil {
		t.Fatalf("store.New with isolated schema %s: %v", schema, err)
	}
	t.Cleanup(func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer dropCancel()
		st.CleanupIsolatedRLSRole(dropCtx)
		st.Close()
	})
	return st
}

func TestPostgresMigrationsAuthVaultRBACAndJobQueue(t *testing.T) {
	st := openIsolatedTestStore(t)
	ctx := context.Background()

	// 1. Migrations must be strictly idempotent
	if err := st.Migrate(ctx); err != nil {
		t.Fatalf("second Migrate() failed: %v", err)
	}

	// 2. Auth initial setup, duplicate-setup protection, password check, and RBAC user isolation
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

	needsSetup, err := authSvc.NeedsSetup(ctx)
	if err != nil || !needsSetup {
		t.Fatalf("expected NeedsSetup=true on empty DB, got (%v, %v)", needsSetup, err)
	}

	adminUser, err := authSvc.SetupInitialAdmin(ctx, "admin@example.com", "Admin", "SuperSecretPass123!")
	if err != nil {
		t.Fatalf("SetupInitialAdmin failed: %v", err)
	}
	if adminUser.Role != "owner" {
		t.Fatalf("expected initial user to receive org role 'owner', got %q", adminUser.Role)
	}
	if _, err := authSvc.SetupInitialAdmin(ctx, "attacker@example.com", "Attacker", "AnotherPass123!"); !errors.Is(err, auth.ErrSetupCompleted) {
		t.Fatalf("expected ErrSetupCompleted on second setup, got %v", err)
	}

	if _, err := authSvc.AuthenticatePassword(ctx, "admin@example.com", "wrong-pass"); err == nil {
		t.Fatalf("expected authentication failure for wrong password")
	}
	authed, err := authSvc.AuthenticatePassword(ctx, "admin@example.com", "SuperSecretPass123!")
	if err != nil || authed.ID != adminUser.ID {
		t.Fatalf("expected admin login to succeed, got (%v, %v)", authed, err)
	}

	orgAdminUser, err := authSvc.CreateUser(ctx, "orgadmin@example.com", "Org Admin", "AdminPass123!", "admin", nil)
	if err != nil {
		t.Fatalf("CreateUser org admin failed: %v", err)
	}
	memberUser, err := authSvc.CreateUser(ctx, "member@example.com", "Member", "MemberPass123!", "member", nil)
	if err != nil {
		t.Fatalf("CreateUser member failed: %v", err)
	}

	// Last org owner cannot be demoted; org admin cannot modify or delete owner/admin accounts
	if err := authSvc.UpdateUserRole(ctx, adminUser.ID, "admin", "owner"); err == nil {
		t.Fatalf("expected demoting the last org owner to fail")
	}
	if err := authSvc.UpdateUserRole(ctx, memberUser.ID, "owner", "admin"); auth.HTTPStatusForError(err, 0) != http.StatusForbidden {
		t.Fatalf("expected org admin promoting to owner to return 403, got %v", err)
	}
	if err := authSvc.DeleteUser(ctx, adminUser.ID, orgAdminUser.ID, "admin"); auth.HTTPStatusForError(err, 0) != http.StatusForbidden {
		t.Fatalf("expected org admin deleting org owner to return 403, got %v", err)
	}

	// 3. Vault AES-256-GCM envelope encryption, versioning, rollback, and project RBAC
	proj, err := vaultSvc.CreateProject(ctx, "Payments API", "payments-api", "Core billing", adminUser.ID)
	if err != nil {
		t.Fatalf("CreateProject failed: %v", err)
	}
	if proj.ProjectRole != "owner" {
		t.Fatalf("expected project creator role 'owner', got %q", proj.ProjectRole)
	}
	if len(proj.Environments) == 0 {
		t.Fatalf("expected default environments to be created")
	}
	prodEnvID := proj.Environments[0].ID

	// Org admin holds effective 'admin' (not 'owner') on projects they do not own
	orgAdminProjRole, err := authSvc.GetProjectRole(ctx, proj.ID, orgAdminUser.ID, orgAdminUser.Role)
	if err != nil || orgAdminProjRole != "admin" {
		t.Fatalf("expected org admin effective project role 'admin', got (%q, %v)", orgAdminProjRole, err)
	}
	orgAdminProjects, err := vaultSvc.ListProjects(ctx, orgAdminUser.ID, orgAdminUser.Role)
	if err != nil || len(orgAdminProjects) != 1 || orgAdminProjects[0].ProjectRole != "admin" {
		t.Fatalf("expected org admin ListProjects role 'admin', got (%+v, %v)", orgAdminProjects, err)
	}

	// Project admin cannot assign owner or modify/remove project owner; last project owner is protected
	if _, err := authSvc.UpsertProjectMember(ctx, proj.ID, memberUser.Email, "owner", "admin"); auth.HTTPStatusForError(err, 0) != http.StatusForbidden {
		t.Fatalf("expected project admin assigning owner to return 403, got %v", err)
	}
	if err := authSvc.RemoveProjectMember(ctx, proj.ID, adminUser.ID, "admin"); auth.HTTPStatusForError(err, 0) != http.StatusForbidden {
		t.Fatalf("expected project admin removing owner to return 403, got %v", err)
	}
	if err := authSvc.RemoveProjectMember(ctx, proj.ID, adminUser.ID, "owner"); err == nil {
		t.Fatalf("expected removing the last project owner to fail")
	}
	if _, err := authSvc.UpsertProjectMember(ctx, proj.ID, adminUser.ID, "admin", "owner"); err == nil {
		t.Fatalf("expected demoting the last project owner to fail")
	}

	// Non-member user must NOT see projects they were not granted access to
	memberProjects, err := vaultSvc.ListProjects(ctx, memberUser.ID, memberUser.Role)
	if err != nil {
		t.Fatalf("ListProjects for non-member failed: %v", err)
	}
	if len(memberProjects) != 0 {
		t.Fatalf("expected 0 projects for unassigned member, got %d", len(memberProjects))
	}

	// Owner can add a second owner, then safely demote the first owner
	if _, err := authSvc.UpsertProjectMember(ctx, proj.ID, orgAdminUser.Email, "owner", "owner"); err != nil {
		t.Fatalf("expected owner to grant project owner role, got %v", err)
	}
	orgAdminProjRole, err = authSvc.GetProjectRole(ctx, proj.ID, orgAdminUser.ID, orgAdminUser.Role)
	if err != nil || orgAdminProjRole != "owner" {
		t.Fatalf("expected org admin explicitly assigned as project owner to have role 'owner', got (%q, %v)", orgAdminProjRole, err)
	}
	if _, err := authSvc.UpsertProjectMember(ctx, proj.ID, adminUser.ID, "admin", "owner"); err != nil {
		t.Fatalf("expected demoting owner when another owner exists to succeed, got %v", err)
	}

	plainV1 := "sk_live_first_version_value_12345"
	plainV2 := "sk_live_second_version_value_67890"
	secV1, err := vaultSvc.UpsertSecret(ctx, proj.ID, prodEnvID, "/", "STRIPE_KEY", plainV1, "Stripe API key", "initial", adminUser.Email)
	if err != nil {
		t.Fatalf("UpsertSecret v1 failed: %v", err)
	}
	if secV1.CurrentVersion != 1 {
		t.Fatalf("expected version 1, got %d", secV1.CurrentVersion)
	}
	secV2, err := vaultSvc.UpsertSecret(ctx, proj.ID, prodEnvID, "/", "STRIPE_KEY", plainV2, "", "rotate", adminUser.Email)
	if err != nil {
		t.Fatalf("UpsertSecret v2 failed: %v", err)
	}
	if secV2.CurrentVersion != 2 {
		t.Fatalf("expected version 2, got %d", secV2.CurrentVersion)
	}

	// Verify ciphertext stored in Postgres does NOT leak plaintext
	var rawCiphertext []byte
	if err := st.Pool.QueryRow(ctx, `SELECT ciphertext FROM secret_versions WHERE secret_id = $1 AND version = 2`, secV2.ID).Scan(&rawCiphertext); err != nil {
		t.Fatalf("query raw ciphertext: %v", err)
	}
	if bytes.Contains(rawCiphertext, []byte(plainV2)) {
		t.Fatalf("plaintext secret leaked into stored ciphertext")
	}

	secrets, err := vaultSvc.ListSecrets(ctx, proj.ID, prodEnvID, "/")
	if err != nil || len(secrets) != 1 || secrets[0].Value != plainV2 {
		t.Fatalf("expected decrypted v2 secret %q, got (%+v, %v)", plainV2, secrets, err)
	}

	rolled, err := vaultSvc.RollbackSecret(ctx, proj.ID, secV2.ID, 1, adminUser.Email)
	if err != nil {
		t.Fatalf("RollbackSecret failed: %v", err)
	}
	if rolled.CurrentVersion != 3 || rolled.Value != plainV1 {
		t.Fatalf("expected rollback to produce v3 with v1 value %q, got v%d=%q", plainV1, rolled.CurrentVersion, rolled.Value)
	}

	// 4. Job queue claim, retry, completion, stuck-job recovery, and maintenance cleanup
	if err := st.EnqueueJob(ctx, "sync.run", map[string]string{"sync_id": "s-1", "trigger": "manual"}); err != nil {
		t.Fatalf("EnqueueJob failed: %v", err)
	}
	claimed, err := st.ClaimNextJob(ctx)
	if err != nil || claimed == nil {
		t.Fatalf("ClaimNextJob failed: (%v, %v)", claimed, err)
	}
	if claimed.Attempts != 1 {
		t.Fatalf("expected attempts=1, got %d", claimed.Attempts)
	}
	if err := st.CompleteJob(ctx, claimed.ID); err != nil {
		t.Fatalf("CompleteJob failed: %v", err)
	}

	// Insert two stuck running jobs (one retryable, one exhausted) and one active running job
	staleLock := time.Now().UTC().Add(-20 * time.Minute)
	freshLock := time.Now().UTC().Add(-1 * time.Minute)
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO jobs(kind, payload, status, attempts, max_attempts, locked_at)
		VALUES
			('sync.run', '{}'::jsonb, 'running', 1, 3, $1),
			('sync.run', '{}'::jsonb, 'running', 3, 3, $1),
			('sync.run', '{}'::jsonb, 'running', 1, 3, $2)
	`, staleLock, freshLock); err != nil {
		t.Fatalf("seed stuck jobs: %v", err)
	}

	requeued, failedCount, err := st.RecoverStuckJobs(ctx, 10*time.Minute)
	if err != nil {
		t.Fatalf("RecoverStuckJobs failed: %v", err)
	}
	if requeued != 1 || failedCount != 1 {
		t.Fatalf("expected requeued=1 and failed=1, got (%d, %d)", requeued, failedCount)
	}

	// Verify expired sessions and aged completed jobs are pruned while fresh ones remain
	activeTok, _, err := authSvc.CreateSession(ctx, adminUser.ID)
	if err != nil || activeTok == "" {
		t.Fatalf("CreateSession failed: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO sessions(id, user_id, token_hash, expires_at)
		VALUES($1, $2, $3, $4)
	`, uuid.NewString(), adminUser.ID, crypto.HashToken("expired-tok"), time.Now().UTC().Add(-1*time.Hour)); err != nil {
		t.Fatalf("seed expired session: %v", err)
	}
	if _, err := st.Pool.Exec(ctx, `
		INSERT INTO jobs(kind, payload, status, created_at)
		VALUES('sync.run', '{}'::jsonb, 'completed', $1)
	`, time.Now().UTC().Add(-10*24*time.Hour)); err != nil {
		t.Fatalf("seed old completed job: %v", err)
	}

	delJobs, delSessions, err := st.CleanupMaintenance(ctx, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("CleanupMaintenance failed: %v", err)
	}
	if delJobs != 1 || delSessions != 1 {
		t.Fatalf("expected 1 deleted old job and 1 deleted expired session, got (%d, %d)", delJobs, delSessions)
	}

	var remainingSessions int
	if err := st.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM sessions`).Scan(&remainingSessions); err != nil {
		t.Fatalf("count remaining sessions: %v", err)
	}
	if remainingSessions != 1 {
		t.Fatalf("expected active session to be preserved, got %d sessions", remainingSessions)
	}
}
