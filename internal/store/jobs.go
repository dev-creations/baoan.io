package store

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// EnqueueJob inserts a background job into the Postgres-backed queue (zero Redis required).
func (s *Store) EnqueueJob(ctx context.Context, kind string, payload any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = s.DB(ctx).Exec(ctx, `INSERT INTO jobs(kind, payload) VALUES($1, $2)`, kind, b)
	return err
}

// ClaimNextJob atomically leases the next ready job using SKIP LOCKED.
func (s *Store) ClaimNextJob(ctx context.Context) (*Job, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	var j Job
	err = tx.QueryRow(ctx, `
		SELECT id, kind, payload, status, attempts, max_attempts, last_error
		FROM jobs
		WHERE status = 'pending' AND run_at <= NOW()
		ORDER BY id ASC
		FOR UPDATE SKIP LOCKED
		LIMIT 1
	`).Scan(&j.ID, &j.Kind, &j.Payload, &j.Status, &j.Attempts, &j.MaxAttempts, &j.LastError)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	_, err = tx.Exec(ctx, `
		UPDATE jobs
		SET status = 'running', attempts = attempts + 1, locked_at = NOW()
		WHERE id = $1
	`, j.ID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	j.Attempts++
	return &j, nil
}

func (s *Store) CompleteJob(ctx context.Context, id int64) error {
	_, err := s.Pool.Exec(ctx, `UPDATE jobs SET status = 'completed', last_error = '' WHERE id = $1`, id)
	return err
}

func (s *Store) FailJob(ctx context.Context, j *Job, jobErr error) error {
	msg := ""
	if jobErr != nil {
		msg = jobErr.Error()
	}
	if j.Attempts < j.MaxAttempts {
		backoff := time.Duration(j.Attempts*j.Attempts*5) * time.Second
		_, err := s.Pool.Exec(ctx, `
			UPDATE jobs
			SET status = 'pending', last_error = $2, run_at = NOW() + $3::interval
			WHERE id = $1
		`, j.ID, msg, backoff.String())
		return err
	}
	_, err := s.Pool.Exec(ctx, `UPDATE jobs SET status = 'failed', last_error = $2 WHERE id = $1`, j.ID, msg)
	return err
}

// RecoverStuckJobs requeues jobs left in 'running' state longer than staleAfter (e.g. after a crash/restart)
// when attempts remain, or marks them 'failed' once max_attempts is exhausted.
func (s *Store) RecoverStuckJobs(ctx context.Context, staleAfter time.Duration) (requeued int64, failed int64, err error) {
	if staleAfter <= 0 {
		staleAfter = 10 * time.Minute
	}
	cutoff := time.Now().UTC().Add(-staleAfter)

	res, err := s.Pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'pending',
		    locked_at = NULL,
		    run_at = NOW(),
		    last_error = CASE WHEN last_error = '' THEN 'requeued after worker timeout/restart' ELSE last_error END
		WHERE status = 'running' AND locked_at IS NOT NULL AND locked_at < $1 AND attempts < max_attempts
	`, cutoff)
	if err != nil {
		return 0, 0, err
	}
	requeued = res.RowsAffected()

	res, err = s.Pool.Exec(ctx, `
		UPDATE jobs
		SET status = 'failed',
		    locked_at = NULL,
		    last_error = CASE WHEN last_error = '' THEN 'failed after worker timeout/restart' ELSE last_error END
		WHERE status = 'running' AND locked_at IS NOT NULL AND locked_at < $1 AND attempts >= max_attempts
	`, cutoff)
	if err != nil {
		return requeued, 0, err
	}
	failed = res.RowsAffected()
	return requeued, failed, nil
}

// CleanupMaintenance prunes expired browser sessions and completed/failed jobs older than jobRetention.
func (s *Store) CleanupMaintenance(ctx context.Context, jobRetention time.Duration) (deletedJobs int64, deletedSessions int64, err error) {
	if jobRetention <= 0 {
		jobRetention = 7 * 24 * time.Hour
	}
	jobCutoff := time.Now().UTC().Add(-jobRetention)

	res, err := s.Pool.Exec(ctx, `
		DELETE FROM jobs
		WHERE status IN ('completed', 'failed') AND created_at < $1
	`, jobCutoff)
	if err != nil {
		return 0, 0, err
	}
	deletedJobs = res.RowsAffected()

	res, err = s.Pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < NOW()`)
	if err != nil {
		return deletedJobs, 0, err
	}
	deletedSessions = res.RowsAffected()

	_, _ = s.Pool.Exec(ctx, `DELETE FROM password_reset_tokens WHERE expires_at < NOW() OR (used_at IS NOT NULL AND used_at < NOW() - INTERVAL '7 days')`)
	_, _ = s.Pool.Exec(ctx, `DELETE FROM user_invites WHERE accepted_at IS NULL AND expires_at < NOW() - INTERVAL '7 days'`)

	return deletedJobs, deletedSessions, nil
}

// WriteAudit appends an immutable audit log entry.
// Client IP addresses are intentionally omitted for privacy; actor identity
// (user email or obfuscated service token label) is recorded instead.
func (s *Store) WriteAudit(ctx context.Context, actorType, actorID, actorLabel, action, resourceType, resourceID string, projectID *string, meta map[string]any, _ string) {
	if meta == nil {
		meta = map[string]any{}
	}
	b, _ := json.Marshal(meta)
	_, err := s.DB(ctx).Exec(ctx, `
		INSERT INTO audit_logs(id, actor_type, actor_id, actor_label, action, resource_type, resource_id, project_id, metadata, ip_address)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
	`, uuid.NewString(), actorType, actorID, actorLabel, action, resourceType, resourceID, projectID, b, "")
	if err != nil {
		slog.Error("failed to write audit log", "action", action, "err", err)
	}
}
