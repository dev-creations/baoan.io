package worker

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
)

type Worker struct {
	store *store.Store
	sync  *bsync.Service
	radar *radar.Service
}

func New(st *store.Store, sy *bsync.Service, rd *radar.Service) *Worker {
	return &Worker{store: st, sync: sy, radar: rd}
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
		}
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return err
		}
		_, err := w.sync.RunSync(ctx, p.SyncID, p.Trigger)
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

	default:
		slog.Warn("unknown job kind", "kind", j.Kind)
		return nil
	}
}
