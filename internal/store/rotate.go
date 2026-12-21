package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/google/uuid"
)

// MasterKeyRotationReport summarizes the number of encrypted records re-wrapped during a master key rotation.
type MasterKeyRotationReport struct {
	ProjectsRewrapped        int `json:"projects_rewrapped"`
	SyncConnectionsRewrapped int `json:"sync_connections_rewrapped"`
	RadarWebhooksRewrapped   int `json:"radar_webhooks_rewrapped"`
	RadarTokensRewrapped     int `json:"radar_tokens_rewrapped"`
	SSOProvidersRewrapped    int `json:"sso_providers_rewrapped"`
	UserTOTPsRewrapped       int `json:"user_totps_rewrapped"`
	SMTPSettingsRewrapped    int `json:"smtp_settings_rewrapped"`
}

// RotateMasterKey atomically decrypts every master-key-wrapped secret in PostgreSQL using oldCipher
// and re-encrypts it with newCipher and freshly generated AES-256-GCM nonces inside a single transaction.
// Project secret_versions remain encrypted under their per-project DEK and require no re-encryption.
func (s *Store) RotateMasterKey(ctx context.Context, oldCipher, newCipher *crypto.Cipher) (*MasterKeyRotationReport, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	rep := &MasterKeyRotationReport{}

	// 1. Project DEKs
	{
		rows, err := tx.Query(ctx, `SELECT id, key_version, encrypted_dek, dek_nonce FROM projects FOR UPDATE`)
		if err != nil {
			return nil, fmt.Errorf("query projects: %w", err)
		}
		type item struct {
			id         string
			keyVersion int
			ct, nonce  []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.keyVersion, &it.ct, &it.nonce); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, it)
		}
		rows.Close()

		for _, it := range items {
			aad := crypto.ProjectDEKAAD(it.id, it.keyVersion)
			dek, err := oldCipher.DecryptWithMaster(it.ct, it.nonce, aad)
			if err != nil {
				return nil, fmt.Errorf("decrypt project %s DEK with current master key: %w", it.id, err)
			}
			newCT, newNonce, err := newCipher.EncryptWithMaster(dek, aad)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE projects SET encrypted_dek = $2, dek_nonce = $3, updated_at = NOW() WHERE id = $1`, it.id, newCT, newNonce); err != nil {
				return nil, err
			}
			rep.ProjectsRewrapped++
		}
	}

	// 2. Sync connections
	{
		rows, err := tx.Query(ctx, `SELECT id, project_id, encrypted_config, config_nonce FROM sync_connections FOR UPDATE`)
		if err != nil {
			return nil, fmt.Errorf("query sync_connections: %w", err)
		}
		type item struct {
			id, projectID string
			ct, nonce     []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.projectID, &it.ct, &it.nonce); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, it)
		}
		rows.Close()

		for _, it := range items {
			aad := crypto.SyncConfigAAD(it.projectID, it.id)
			pt, err := oldCipher.DecryptWithMaster(it.ct, it.nonce, aad)
			if err != nil {
				return nil, fmt.Errorf("decrypt sync connection %s: %w", it.id, err)
			}
			newCT, newNonce, err := newCipher.EncryptWithMaster(pt, aad)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE sync_connections SET encrypted_config = $2, config_nonce = $3, updated_at = NOW() WHERE id = $1`, it.id, newCT, newNonce); err != nil {
				return nil, err
			}
			rep.SyncConnectionsRewrapped++
		}
	}

	// 3. Radar webhook secrets & private repository access tokens
	{
		rows, err := tx.Query(ctx, `
			SELECT id, project_id, encrypted_webhook_secret, webhook_secret_nonce, encrypted_access_token, access_token_nonce
			FROM radar_sources FOR UPDATE
		`)
		if err != nil {
			return nil, fmt.Errorf("query radar_sources: %w", err)
		}
		type item struct {
			id, projectID  string
			whCT, whNonce  []byte
			tokCT, tokNonc []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.projectID, &it.whCT, &it.whNonce, &it.tokCT, &it.tokNonc); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, it)
		}
		rows.Close()

		for _, it := range items {
			if len(it.whCT) > 0 && len(it.whNonce) > 0 {
				aad := crypto.RadarWebhookAAD(it.projectID, it.id)
				pt, err := oldCipher.DecryptWithMaster(it.whCT, it.whNonce, aad)
				if err != nil {
					return nil, fmt.Errorf("decrypt radar webhook %s: %w", it.id, err)
				}
				newCT, newNonce, err := newCipher.EncryptWithMaster(pt, aad)
				if err != nil {
					return nil, err
				}
				if _, err := tx.Exec(ctx, `UPDATE radar_sources SET encrypted_webhook_secret = $2, webhook_secret_nonce = $3 WHERE id = $1`, it.id, newCT, newNonce); err != nil {
					return nil, err
				}
				rep.RadarWebhooksRewrapped++
			}
			if len(it.tokCT) > 0 && len(it.tokNonc) > 0 {
				aad := crypto.RadarAccessTokenAAD(it.projectID, it.id)
				pt, err := oldCipher.DecryptWithMaster(it.tokCT, it.tokNonc, aad)
				if err != nil {
					return nil, fmt.Errorf("decrypt radar access token %s: %w", it.id, err)
				}
				newCT, newNonce, err := newCipher.EncryptWithMaster(pt, aad)
				if err != nil {
					return nil, err
				}
				if _, err := tx.Exec(ctx, `UPDATE radar_sources SET encrypted_access_token = $2, access_token_nonce = $3 WHERE id = $1`, it.id, newCT, newNonce); err != nil {
					return nil, err
				}
				rep.RadarTokensRewrapped++
			}
		}
	}

	// 4. SSO provider client secrets
	{
		rows, err := tx.Query(ctx, `
			SELECT provider, encrypted_client_secret, secret_nonce
			FROM sso_providers WHERE encrypted_client_secret IS NOT NULL AND secret_nonce IS NOT NULL FOR UPDATE
		`)
		if err != nil {
			return nil, fmt.Errorf("query sso_providers: %w", err)
		}
		type item struct {
			provider  string
			ct, nonce []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.provider, &it.ct, &it.nonce); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, it)
		}
		rows.Close()

		for _, it := range items {
			if len(it.ct) == 0 || len(it.nonce) == 0 {
				continue
			}
			aad := crypto.SSOProviderAAD(it.provider)
			pt, err := oldCipher.DecryptWithMaster(it.ct, it.nonce, aad)
			if err != nil {
				return nil, fmt.Errorf("decrypt sso provider %s secret: %w", it.provider, err)
			}
			newCT, newNonce, err := newCipher.EncryptWithMaster(pt, aad)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE sso_providers SET encrypted_client_secret = $2, secret_nonce = $3, updated_at = NOW() WHERE provider = $1`, it.provider, newCT, newNonce); err != nil {
				return nil, err
			}
			rep.SSOProvidersRewrapped++
		}
	}

	// 5. User TOTP secrets
	{
		rows, err := tx.Query(ctx, `
			SELECT id, encrypted_totp_secret, totp_secret_nonce
			FROM users WHERE encrypted_totp_secret IS NOT NULL AND totp_secret_nonce IS NOT NULL FOR UPDATE
		`)
		if err != nil {
			return nil, fmt.Errorf("query user totp secrets: %w", err)
		}
		type item struct {
			id        string
			ct, nonce []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.ct, &it.nonce); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, it)
		}
		rows.Close()

		for _, it := range items {
			if len(it.ct) == 0 || len(it.nonce) == 0 {
				continue
			}
			aad := crypto.UserTOTPAAD(it.id)
			pt, err := oldCipher.DecryptWithMaster(it.ct, it.nonce, aad)
			if err != nil {
				return nil, fmt.Errorf("decrypt user %s TOTP secret: %w", it.id, err)
			}
			newCT, newNonce, err := newCipher.EncryptWithMaster(pt, aad)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE users SET encrypted_totp_secret = $2, totp_secret_nonce = $3, updated_at = NOW() WHERE id = $1`, it.id, newCT, newNonce); err != nil {
				return nil, err
			}
			rep.UserTOTPsRewrapped++
		}
	}

	// 6. SMTP server credentials
	{
		rows, err := tx.Query(ctx, `
			SELECT id, encrypted_password, password_nonce
			FROM smtp_settings WHERE encrypted_password IS NOT NULL AND password_nonce IS NOT NULL FOR UPDATE
		`)
		if err != nil {
			return nil, fmt.Errorf("query smtp_settings: %w", err)
		}
		type item struct {
			id        string
			ct, nonce []byte
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.id, &it.ct, &it.nonce); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, it)
		}
		rows.Close()

		for _, it := range items {
			if len(it.ct) == 0 || len(it.nonce) == 0 {
				continue
			}
			aad := crypto.SMTPSettingsAAD()
			pt, err := oldCipher.DecryptWithMaster(it.ct, it.nonce, aad)
			if err != nil {
				return nil, fmt.Errorf("decrypt smtp_settings %s password: %w", it.id, err)
			}
			newCT, newNonce, err := newCipher.EncryptWithMaster(pt, aad)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE smtp_settings SET encrypted_password = $2, password_nonce = $3, updated_at = NOW() WHERE id = $1`, it.id, newCT, newNonce); err != nil {
				return nil, err
			}
			rep.SMTPSettingsRewrapped++
		}
	}

	metaB, _ := json.Marshal(rep)
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_logs(id, actor_type, actor_id, actor_label, action, resource_type, resource_id, metadata, ip_address)
		VALUES($1, 'system', 'cli', 'baoan-server --rotate-master-key', 'system.master_key.rotate', 'master_key', 'root', $2, '')
	`, uuid.NewString(), metaB); err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return rep, nil
}
