package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/sandbox"
	"github.com/dev-creations/baoan.io/internal/store"
)

// baoan-scanner is the isolated, zero-secret Radar repository scanner binary.
// It has NO access to PostgreSQL, BAOAN_MASTER_KEY, or /data.
//
// Modes:
//   - Sidecar HTTP server (VPS / Docker Compose / Coolify): baoan-scanner --listen :8090
//   - Ephemeral one-shot Job (Kubernetes / Docker --rm):    baoan-scanner --oneshot
func main() {
	var (
		oneshot       bool
		healthcheck   bool
		listenAddr    string
		maxConcurrent int
	)
	flag.BoolVar(&oneshot, "oneshot", false, "Run a single repo scan from BAOAN_SCAN_* env vars and print result JSON to stdout")
	flag.BoolVar(&healthcheck, "healthcheck", false, "Probe local /health endpoint and exit 0 if healthy")
	flag.StringVar(&listenAddr, "listen", envOr("BAOAN_SCANNER_ADDR", ":8090"), "Listen address for sidecar HTTP mode")
	flag.IntVar(&maxConcurrent, "max-concurrent", 4, "Maximum concurrent repository scans in sidecar mode")
	flag.Parse()

	if healthcheck {
		os.Exit(runHealthcheck(listenAddr))
	}

	if oneshot {
		os.Exit(runOneshot())
	}

	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	token := strings.TrimSpace(os.Getenv("BAOAN_SANDBOX_SIDECAR_TOKEN"))
	if token == "" {
		slog.Error("BAOAN_SANDBOX_SIDECAR_TOKEN must be set to run baoan-scanner in sidecar mode")
		os.Exit(1)
	}

	allowPrivate := envBool("BAOAN_SCANNER_ALLOW_PRIVATE", false)
	handler := sandbox.NewSidecarHandler(token, maxConcurrent, &allowPrivate)

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      3 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		slog.Info("Baoan Isolated Radar Scanner listening", "addr", srv.Addr, "allow_private", allowPrivate, "max_concurrent", maxConcurrent)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			slog.Error("scanner server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down baoan-scanner...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}

func runOneshot() int {
	repoURL := strings.TrimSpace(os.Getenv("BAOAN_SCAN_REPO_URL"))
	branch := strings.TrimSpace(os.Getenv("BAOAN_SCAN_BRANCH"))
	provider := strings.TrimSpace(os.Getenv("BAOAN_SCAN_PROVIDER"))
	accessToken := strings.TrimSpace(os.Getenv("BAOAN_SCAN_ACCESS_TOKEN"))
	allowPrivate := envBool("BAOAN_SCAN_ALLOW_PRIVATE", false)

	var customRules []store.RadarRule
	if rawRules := strings.TrimSpace(os.Getenv("BAOAN_SCAN_RULES_JSON")); rawRules != "" && rawRules != "null" {
		if err := json.Unmarshal([]byte(rawRules), &customRules); err != nil {
			emitOneshot(sandbox.ScanResult{Error: "invalid BAOAN_SCAN_RULES_JSON: " + err.Error()})
			return 1
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	matches, err := radar.NewEngine(customRules).ScanRemoteRepoWithAuth(ctx, repoURL, branch, provider, accessToken, allowPrivate)
	if err != nil {
		emitOneshot(sandbox.ScanResult{Error: err.Error()})
		return 1
	}
	if matches == nil {
		matches = []radar.Match{}
	}
	emitOneshot(sandbox.ScanResult{Matches: matches})
	return 0
}

func emitOneshot(res sandbox.ScanResult) {
	b, _ := json.Marshal(res)
	fmt.Printf("%s%s\n", sandbox.ResultPrefix, string(b))
}

func runHealthcheck(listenAddr string) int {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil || port == "" {
		port = "8090"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get("http://" + net.JoinHostPort(host, port) + "/health")
	if err != nil {
		return 1
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func envOr(k, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return fallback
}

func envBool(k string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(k))
	if v == "" {
		return fallback
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fallback
	}
	return b
}
