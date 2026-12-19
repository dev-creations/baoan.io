package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"time"
)

// devtarget is a lightweight local test service for docker-compose.yml.
// It lets you immediately test Baoan's:
//   1. Webhook Secret Syncs (POST /webhook)
//   2. Agent Vault Credential Injection & Response Redaction (ANY /v1/echo)
//   3. Agent Vault MCP Tool Filtering (POST /v1/mcp)
func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "9090"
	}

	var mu sync.Mutex
	var lastWebhooks []map[string]any

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "baoan-devtarget"})
	})

	mux.HandleFunc("/webhook", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var payload map[string]any
		_ = json.Unmarshal(body, &payload)
		entry := map[string]any{
			"received_at": time.Now().UTC().Format(time.RFC3339),
			"signature":   r.Header.Get("X-Baoan-Signature"),
			"payload":     payload,
		}
		mu.Lock()
		lastWebhooks = append([]map[string]any{entry}, lastWebhooks...)
		if len(lastWebhooks) > 20 {
			lastWebhooks = lastWebhooks[:20]
		}
		mu.Unlock()
		slog.Info("received Baoan sync webhook", "signature_present", r.Header.Get("X-Baoan-Signature") != "")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "received": true})
	})

	mux.HandleFunc("/webhooks/history", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(lastWebhooks)
	})

	// Echoes headers & body back (great for testing Baoan Agent Vault Injection + Response Redaction!)
	mux.HandleFunc("/v1/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"method":           r.Method,
			"path":             r.URL.Path,
			"query":            r.URL.RawQuery,
			"authorization":    r.Header.Get("Authorization"),
			"x_api_key":        r.Header.Get("X-API-Key"),
			"has_auth_header":  r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "",
			"echoed_body":      string(body),
			"note":             "If Baoan Agent Vault injected a secret, Baoan will automatically redact it before this response reaches the agent!",
		})
	})

	// Mock MCP JSON-RPC endpoint
	mux.HandleFunc("/v1/mcp", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var rpc struct {
			ID     any `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		_ = json.Unmarshal(body, &rpc)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      rpc.ID,
			"result": map[string]any{
				"executed_tool":   rpc.Params.Name,
				"auth_injected":   r.Header.Get("Authorization") != "",
				"message":         "MCP tool executed upstream on devtarget",
			},
		})
	})

	slog.Info("baoan-devtarget listening", "port", port)
	if err := http.ListenAndServe(":"+port, mux); err != nil {
		slog.Error("devtarget failed", "err", err)
		os.Exit(1)
	}
}
