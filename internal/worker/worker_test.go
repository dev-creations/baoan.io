package worker

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/dev-creations/baoan.io/internal/mailer"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
)

func TestWorkerNewAndWireEmailAlertHooks(t *testing.T) {
	w := New(nil, nil, nil, nil)
	if w == nil {
		t.Fatal("expected non-nil worker")
	}

	// Nil store/mailer must be a safe no-op.
	WireEmailAlertHooks(nil, nil, nil, nil)
	WireEmailAlertHooks(&store.Store{}, nil, nil, nil)
	WireEmailAlertHooks(nil, &radar.Service{}, &bsync.Service{}, &mailer.Service{})

	// Non-nil dependencies register both hooks without panicking.
	WireEmailAlertHooks(&store.Store{}, &radar.Service{}, &bsync.Service{}, &mailer.Service{})
}

func TestWorkerExecuteDispatchEdgeCases(t *testing.T) {
	ctx := context.Background()
	w := New(nil, nil, nil, nil)

	// Unknown job kind should succeed as a logged no-op.
	if err := w.execute(ctx, &store.Job{ID: 1, Kind: "unknown.kind", Payload: json.RawMessage(`{}`)}); err != nil {
		t.Fatalf("expected nil error for unknown job kind, got %v", err)
	}

	// Mail jobs with nil mailer should be skipped without error.
	for i, kind := range []string{"mail.alert_radar", "mail.alert_sync_failure"} {
		if err := w.execute(ctx, &store.Job{ID: int64(i + 2), Kind: kind, Payload: json.RawMessage(`{}`)}); err != nil {
			t.Fatalf("expected nil error for %s with nil mailer, got %v", kind, err)
		}
	}

	// Malformed JSON payloads must return an unmarshal error before invoking downstream services.
	wWithMailer := New(nil, nil, nil, &mailer.Service{})
	for i, kind := range []string{"sync.run", "radar.scan_source", "mail.alert_radar", "mail.alert_sync_failure"} {
		err := wWithMailer.execute(ctx, &store.Job{ID: int64(i + 10), Kind: kind, Payload: json.RawMessage(`{not-json`)})
		if err == nil {
			t.Fatalf("expected JSON unmarshal error for %s", kind)
		}
	}
}
