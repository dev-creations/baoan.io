package worker

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/dev-creations/baoan.io/internal/mailer"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
)

type Worker struct {
	store  *store.Store
	sync   *bsync.Service
	radar  *radar.Service
	mailer *mailer.Service
}

func New(st *store.Store, sy *bsync.Service, rd *radar.Service, ml *mailer.Service) *Worker {
	return &Worker{store: st, sync: sy, radar: rd, mailer: ml}
}

// WireEmailAlertHooks connects Radar new-finding events and Sync failure transitions
// to the Postgres-backed background worker queue when SMTP alerting is active.
func WireEmailAlertHooks(st *store.Store, rd *radar.Service, sy *bsync.Service, ml *mailer.Service) {
	if st == nil || ml == nil {
		return
	}
	if rd != nil {
		rd.SetNewFindingsHook(func(ctx context.Context, projectID string, sourceID *string, newMatches []radar.Match) {
			if len(newMatches) == 0 || !ml.ShouldNotifyRadar(ctx) {
				return
			}
			items := make([]mailer.RadarAlertItem, 0, len(newMatches))
			for _, m := range newMatches {
				items = append(items, mailer.RadarAlertItem{
					RuleID:               m.RuleID,
					RuleName:             m.RuleName,
					Severity:             m.Severity,
					FilePath:             m.FilePath,
					LineNumber:           m.LineNumber,
					CommitSHA:            m.CommitSHA,
					Author:               m.Author,
					MatchPreviewRedacted: m.MatchPreviewRedacted,
				})
			}
			if err := st.EnqueueJob(ctx, "mail.alert_radar", map[string]any{
				"project_id": projectID,
				"source_id":  sourceID,
				"findings":   items,
			}); err != nil {
				slog.Warn("failed to enqueue radar email alert job", "project_id", projectID, "err", err)
			}
		})
	}
	if sy != nil {
		sy.SetSyncFailedHook(func(ctx context.Context, s *store.SecretSync, runErr error) {
			if s == nil || runErr == nil || !ml.ShouldNotifySyncFailure(ctx) {
				return
			}
			if err := st.EnqueueJob(ctx, "mail.alert_sync_failure", map[string]any{
				"project_id":       s.ProjectID,
				"sync_name":        s.Name,
				"provider":         s.Provider,
				"environment_slug": s.EnvironmentSlug,
				"error_message":    runErr.Error(),
			}); err != nil {
				slog.Warn("failed to enqueue sync failure alert job", "sync_id", s.ID, "err", err)
			}
		})
	}
}

const (
	stuckJobTimeout     = 10 * time.Minute
	jobRetentionPeriod  = 7 * 24 * time.Hour
	maintenanceInterval = 5 * time.Minute
)

func (w *Worker) Run(ctx context.Context) {
	slog.Info("background worker started (postgres job queue)")
	w.runMaintenance(ctx)

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	maintenanceTicker := time.NewTicker(maintenanceInterval)
	defer maintenanceTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			slog.Info("background worker stopped")
			return
		case <-maintenanceTicker.C:
			w.runMaintenance(ctx)
		case <-ticker.C:
			for {
				job, err := w.store.ClaimNextJob(ctx)
				if err != nil {
					slog.Error("claim job error", "err", err)
					break
				}
				if job == nil {
					break
				}
				if err := w.execute(ctx, job); err != nil {
					slog.Warn("job failed", "id", job.ID, "kind", job.Kind, "attempt", job.Attempts, "err", err)
					_ = w.store.FailJob(ctx, job, err)
				} else {
					_ = w.store.CompleteJob(ctx, job.ID)
				}
			}
		}
	}
}

func (w *Worker) runMaintenance(ctx context.Context) {
	requeued, failed, err := w.store.RecoverStuckJobs(ctx, stuckJobTimeout)
	if err != nil {
		slog.Warn("stuck job recovery error", "err", err)
	} else if requeued > 0 || failed > 0 {
		slog.Info("recovered stuck background jobs", "requeued", requeued, "failed", failed)
	}

	deletedJobs, deletedSessions, err := w.store.CleanupMaintenance(ctx, jobRetentionPeriod)
	if err != nil {
		slog.Warn("maintenance cleanup error", "err", err)
	} else if deletedJobs > 0 || deletedSessions > 0 {
		slog.Info("completed periodic DB cleanup", "deleted_jobs", deletedJobs, "deleted_sessions", deletedSessions)
	}
}

func (w *Worker) execute(ctx context.Context, j *store.Job) error {
	switch j.Kind {
	case "sync.run":
		var p struct {
			SyncID  string `json:"sync_id"`
			Trigger string `json:"trigger"`
			EnvID   string `json:"env_id,omitempty"`
		}
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return err
		}
		_, err := w.sync.RunSyncForEnv(ctx, p.SyncID, p.Trigger, p.EnvID)
		return err

	case "radar.scan_source":
		var p struct {
			SourceID string `json:"source_id"`
		}
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return err
		}
		_, err := w.radar.ScanSource(ctx, p.SourceID)
		return err

	case "mail.alert_radar":
		if w.mailer == nil {
			return nil
		}
		var p struct {
			ProjectID string                  `json:"project_id"`
			SourceID  *string                 `json:"source_id,omitempty"`
			Findings  []mailer.RadarAlertItem `json:"findings"`
		}
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return err
		}
		return w.mailer.NotifyRadarFindings(ctx, p.ProjectID, p.SourceID, p.Findings)

	case "mail.alert_sync_failure":
		if w.mailer == nil {
			return nil
		}
		var p struct {
			ProjectID       string `json:"project_id"`
			SyncName        string `json:"sync_name"`
			Provider        string `json:"provider"`
			EnvironmentSlug string `json:"environment_slug"`
			ErrorMessage    string `json:"error_message"`
		}
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return err
		}
		return w.mailer.NotifySyncFailure(ctx, p.ProjectID, p.SyncName, p.Provider, p.EnvironmentSlug, p.ErrorMessage)

	default:
		slog.Warn("unknown job kind", "kind", j.Kind)
		return nil
	}
}
