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

// devtarget is a lightweight local test service for docker-compose.yml (`--profile dev`).
// It lets you immediately test Baoan's:
//  1. Webhook Secret Syncs (POST /webhook)
//  2. Agent Vault Credential Injection & Response Redaction (ANY /v1/echo)
//  3. Agent Vault MCP Tool Filtering (POST /v1/mcp)
func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "9090"
	}

	var mu sync.Mutex
	var lastWebhooks []map[string]any

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok", "service": "baoan-devtarget"})

		case "/webhook":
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
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "received": true})

		case "/webhooks/history":
			mu.Lock()
			defer mu.Unlock()
			_ = json.NewEncoder(w).Encode(lastWebhooks)

		case "/v1/echo":
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"method":          r.Method,
				"path":            r.URL.Path,
				"query":           r.URL.RawQuery,
				"authorization":   r.Header.Get("Authorization"),
				"x_api_key":       r.Header.Get("X-API-Key"),
				"has_auth_header": r.Header.Get("Authorization") != "" || r.Header.Get("X-API-Key") != "",
				"echoed_body":     string(body),
				"note":            "If Baoan Agent Vault injected a secret, Baoan will automatically redact it before this response reaches the agent!",
			})

		case "/v1/mcp":
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
			var rpc struct {
				ID     any `json:"id"`
				Method string `json:"method"`
				Params struct {
					Name string `json:"name"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &rpc)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0",
				"id":      rpc.ID,
				"result": map[string]any{
					"executed_tool": rpc.Params.Name,
					"auth_injected": r.Header.Get("Authorization") != "",
					"message":       "MCP tool executed upstream on devtarget",
				},
			})

		default:
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "not found"})
		}
	})

	slog.Info("baoan-devtarget listening", "port", port)
	if err := http.ListenAndServe(":"+port, handler); err != nil {
		slog.Error("devtarget failed", "err", err)
		os.Exit(1)
	}
}
