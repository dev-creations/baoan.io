package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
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

func rewrapMasterCiphertext(oldCipher, newCipher *crypto.Cipher, ct, nonce, aad []byte, label string) ([]byte, []byte, error) {
	pt, err := oldCipher.DecryptWithMaster(ct, nonce, aad)
	if err != nil {
		return nil, nil, fmt.Errorf("decrypt %s with current master key: %w", label, err)
	}
	return newCipher.EncryptWithMaster(pt, aad)
}

type simpleEncryptedRow struct {
	key       string
	ct, nonce []byte
}

func rotateSimpleTable(
	ctx context.Context,
	tx pgx.Tx,
	oldCipher, newCipher *crypto.Cipher,
	selectSQL, updateSQL, tableLabel string,
	aadFor func(key string) []byte,
) (int, error) {
	rows, err := tx.Query(ctx, selectSQL)
	if err != nil {
		return 0, fmt.Errorf("query %s: %w", tableLabel, err)
	}
	var items []simpleEncryptedRow
	for rows.Next() {
		var it simpleEncryptedRow
		if err := rows.Scan(&it.key, &it.ct, &it.nonce); err != nil {
			rows.Close()
			return 0, err
		}
		items = append(items, it)
	}
	rows.Close()

	count := 0
	for _, it := range items {
		if len(it.ct) == 0 || len(it.nonce) == 0 {
			continue
		}
		newCT, newNonce, err := rewrapMasterCiphertext(oldCipher, newCipher, it.ct, it.nonce, aadFor(it.key), fmt.Sprintf("%s %s", tableLabel, it.key))
		if err != nil {
			return count, err
		}
		if _, err := tx.Exec(ctx, updateSQL, it.key, newCT, newNonce); err != nil {
			return count, err
		}
		count++
	}
	return count, nil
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

	// 1. Project DEKs (AAD depends on project_id + key_version)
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
			newCT, newNonce, err := rewrapMasterCiphertext(oldCipher, newCipher, it.ct, it.nonce, crypto.ProjectDEKAAD(it.id, it.keyVersion), "project DEK "+it.id)
			if err != nil {
				return nil, err
			}
			if _, err := tx.Exec(ctx, `UPDATE projects SET encrypted_dek = $2, dek_nonce = $3, updated_at = NOW() WHERE id = $1`, it.id, newCT, newNonce); err != nil {
				return nil, err
			}
			rep.ProjectsRewrapped++
		}
	}

	// 2. Sync connections (AAD depends on project_id or "org" + connection_id)
	{
		rows, err := tx.Query(ctx, `SELECT id, COALESCE(project_id::text, ''), encrypted_config, config_nonce FROM sync_connections FOR UPDATE`)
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
			newCT, newNonce, err := rewrapMasterCiphertext(oldCipher, newCipher, it.ct, it.nonce, crypto.SyncConfigAAD(it.projectID, it.id), "sync connection "+it.id)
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
				newCT, newNonce, err := rewrapMasterCiphertext(oldCipher, newCipher, it.whCT, it.whNonce, crypto.RadarWebhookAAD(it.projectID, it.id), "radar webhook "+it.id)
				if err != nil {
					return nil, err
				}
				if _, err := tx.Exec(ctx, `UPDATE radar_sources SET encrypted_webhook_secret = $2, webhook_secret_nonce = $3 WHERE id = $1`, it.id, newCT, newNonce); err != nil {
					return nil, err
				}
				rep.RadarWebhooksRewrapped++
			}
			if len(it.tokCT) > 0 && len(it.tokNonc) > 0 {
				newCT, newNonce, err := rewrapMasterCiphertext(oldCipher, newCipher, it.tokCT, it.tokNonc, crypto.RadarAccessTokenAAD(it.projectID, it.id), "radar access token "+it.id)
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
	if rep.SSOProvidersRewrapped, err = rotateSimpleTable(
		ctx, tx, oldCipher, newCipher,
		`SELECT provider, encrypted_client_secret, secret_nonce FROM sso_providers WHERE encrypted_client_secret IS NOT NULL AND secret_nonce IS NOT NULL FOR UPDATE`,
		`UPDATE sso_providers SET encrypted_client_secret = $2, secret_nonce = $3, updated_at = NOW() WHERE provider = $1`,
		"sso_providers", crypto.SSOProviderAAD,
	); err != nil {
		return nil, err
	}

	// 5. User TOTP secrets
	if rep.UserTOTPsRewrapped, err = rotateSimpleTable(
		ctx, tx, oldCipher, newCipher,
		`SELECT id, encrypted_totp_secret, totp_secret_nonce FROM users WHERE encrypted_totp_secret IS NOT NULL AND totp_secret_nonce IS NOT NULL FOR UPDATE`,
		`UPDATE users SET encrypted_totp_secret = $2, totp_secret_nonce = $3, updated_at = NOW() WHERE id = $1`,
		"users.totp", crypto.UserTOTPAAD,
	); err != nil {
		return nil, err
	}

	// 6. SMTP server credentials
	if rep.SMTPSettingsRewrapped, err = rotateSimpleTable(
		ctx, tx, oldCipher, newCipher,
		`SELECT id, encrypted_password, password_nonce FROM smtp_settings WHERE encrypted_password IS NOT NULL AND password_nonce IS NOT NULL FOR UPDATE`,
		`UPDATE smtp_settings SET encrypted_password = $2, password_nonce = $3, updated_at = NOW() WHERE id = $1`,
		"smtp_settings", func(_ string) []byte { return crypto.SMTPSettingsAAD() },
	); err != nil {
		return nil, err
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
