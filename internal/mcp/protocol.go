package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/dev-creations/baoan.io/internal/agentvault"
	"github.com/dev-creations/baoan.io/internal/auth"
	"github.com/dev-creations/baoan.io/internal/config"
	"github.com/dev-creations/baoan.io/internal/mailer"
	"github.com/dev-creations/baoan.io/internal/radar"
	"github.com/dev-creations/baoan.io/internal/store"
	bsync "github.com/dev-creations/baoan.io/internal/sync"
	"github.com/dev-creations/baoan.io/internal/vault"
)

const (
	protocolVersion = "2025-03-26"
	serverName      = "baoan-mcp"
	serverVersion   = "1.0.0"
	maxMCPBodyBytes = 5 << 20 // 5 MiB for bulk .env imports & snippet scans
)

const serverInstructions = "Baoan MCP is a strict zero-secret-read control plane for managing projects, environments, secret metadata, write-only secret ingestion, sync destinations, Agent Vault policies/sessions, Secret Scanning alerts, and audit logs. Plaintext secret values can NEVER be read through MCP. To work with secrets against external APIs, configure or select an Agent Vault policy and issue a short-lived Agent Vault session token."

type toolDef struct {
	Name        string
	Description string
	Scope       string
	InputSchema map[string]any
	Handler     func(ctx context.Context, p *auth.MCPPrincipal, args json.RawMessage) (any, error)
}

// Server exposes a Streamable HTTP MCP JSON-RPC 2.0 endpoint on /mcp.
type Server struct {
	cfg        *config.Config
	store      *store.Store
	auth       *auth.Service
	vault      *vault.Service
	sync       *bsync.Service
	agentVault *agentvault.Service
	radar      *radar.Service
	mailer     *mailer.Service
	tools      map[string]toolDef
	toolOrder  []string
}

func NewServer(
	cfg *config.Config,
	st *store.Store,
	au *auth.Service,
	va *vault.Service,
	sy *bsync.Service,
	av *agentvault.Service,
	rd *radar.Service,
) *Server {
	s := &Server{
		cfg:        cfg,
		store:      st,
		auth:       au,
		vault:      va,
		sync:       sy,
		agentVault: av,
		radar:      rd,
		tools:      make(map[string]toolDef),
	}
	s.registerWorkspaceTools()
	s.registerSecretTools()
	s.registerSyncTools()
	s.registerAgentRadarAuditTools()
	return s
}

func (s *Server) SetMailer(m *mailer.Service) {
	s.mailer = m
}

func (s *Server) registerTool(def toolDef) {
	if def.InputSchema == nil {
		def.InputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	if _, exists := s.tools[def.Name]; !exists {
		s.toolOrder = append(s.toolOrder, def.Name)
	}
	s.tools[def.Name] = def
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

// ServeHTTP handles MCP Streamable HTTP requests at /mcp.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")

	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST, OPTIONS")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "use POST /mcp with JSON-RPC 2.0 payload"})
		return
	}

	p, err := s.auth.ResolveMCPToken(r)
	if err != nil {
		w.Header().Set("WWW-Authenticate", `Bearer realm="Baoan MCP"`)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	mcpCtx := store.WithRLSActor(r.Context(), store.RLSActor{
		ActorType:  "mcp_token",
		UserID:     p.UserID,
		UserRole:   p.UserRole,
		ProjectIDs: p.ProjectIDs,
		Scopes:     p.Scopes,
	})

	r.Body = http.MaxBytesReader(w, r.Body, maxMCPBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeRPC(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}
	trimmed := strings.TrimSpace(string(rawBody))
	if trimmed == "" {
		writeRPC(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "empty JSON-RPC payload"},
		})
		return
	}

	// Support JSON-RPC 2.0 batch arrays cleanly.
	if strings.HasPrefix(trimmed, "[") {
		var batch []rpcRequest
		if err := json.Unmarshal(rawBody, &batch); err != nil || len(batch) == 0 {
			writeRPC(w, http.StatusBadRequest, rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "invalid JSON-RPC batch"},
			})
			return
		}
		responses := make([]rpcResponse, 0, len(batch))
		for _, item := range batch {
			if resp, send := s.dispatch(mcpCtx, p, item); send {
				responses = append(responses, resp)
			}
		}
		if len(responses) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(responses)
		return
	}

	var req rpcRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeRPC(w, http.StatusBadRequest, rpcResponse{
			JSONRPC: "2.0",
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: -32700, Message: "invalid JSON-RPC request"},
		})
		return
	}
	resp, send := s.dispatch(mcpCtx, p, req)
	if !send {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeRPC(w, http.StatusOK, resp)
}

func writeRPC(w http.ResponseWriter, status int, resp rpcResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(resp)
}

func isNotification(id json.RawMessage) bool {
	s := strings.TrimSpace(string(id))
	return s == ""
}

func (s *Server) dispatch(ctx context.Context, p *auth.MCPPrincipal, req rpcRequest) (rpcResponse, bool) {
	if req.JSONRPC != "" && req.JSONRPC != "2.0" {
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      nonEmptyID(req.ID),
			Error:   &rpcError{Code: -32600, Message: "jsonrpc must be '2.0'"},
		}, true
	}

	// JSON-RPC notifications (no id) never return a body.
	if strings.HasPrefix(req.Method, "notifications/") && isNotification(req.ID) {
		return rpcResponse{}, false
	}

	id := nonEmptyID(req.ID)
	switch req.Method {
	case "initialize":
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"protocolVersion": protocolVersion,
				"capabilities": map[string]any{
					"tools":     map[string]any{},
					"resources": map[string]any{},
				},
				"serverInfo": map[string]any{
					"name":    serverName,
					"version": serverVersion,
				},
				"instructions": serverInstructions,
			},
		}, true

	case "ping":
		return rpcResponse{JSONRPC: "2.0", ID: id, Result: map[string]any{}}, true

	case "tools/list":
		toolsOut := make([]map[string]any, 0, len(s.toolOrder))
		for _, name := range s.toolOrder {
			def := s.tools[name]
			if !p.HasScope(def.Scope) {
				continue
			}
			toolsOut = append(toolsOut, map[string]any{
				"name":        def.Name,
				"description": def.Description,
				"inputSchema": def.InputSchema,
			})
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]any{"tools": toolsOut},
		}, true

	case "tools/call":
		var params struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.Name) == "" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: -32602, Message: "tools/call requires a valid tool name"},
			}, true
		}
		def, ok := s.tools[params.Name]
		if !ok {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("unknown MCP tool %q", params.Name)},
			}, true
		}
		if !p.HasScope(def.Scope) {
			return toolErrorResponse(id, fmt.Sprintf("MCP token %q does not have required scope %q for tool %q", p.TokenName, def.Scope, def.Name)), true
		}
		rawArgs := params.Arguments
		if len(strings.TrimSpace(string(rawArgs))) == 0 {
			rawArgs = json.RawMessage("{}")
		}
		out, err := def.Handler(ctx, p, rawArgs)
		if err != nil {
			return toolErrorResponse(id, err.Error()), true
		}
		return toolSuccessResponse(id, out), true

	case "resources/list":
		resources := []map[string]any{}
		if p.HasScope(auth.MCPScopeRead) {
			resources = append(resources,
				map[string]any{
					"uri":         "baoan://overview",
					"name":        "Workspace Overview",
					"description": "High-level counts of projects, secrets, syncs, active agent sessions, and open Radar findings (zero plaintext secrets).",
					"mimeType":    "application/json",
				},
				map[string]any{
					"uri":         "baoan://projects",
					"name":        "Accessible Projects",
					"description": "List of Baoan projects accessible to this MCP token with environments, favorite flags, and alert counters.",
					"mimeType":    "application/json",
				},
				map[string]any{
					"uri":         "baoan://agent-vault-guide",
					"name":        "Agent Vault Zero-Credential Guide",
					"description": "Instructions for setting up an Agent Vault session so AI agents can call external APIs without reading secret plaintext.",
					"mimeType":    "application/json",
				},
			)
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result:  map[string]any{"resources": resources},
		}, true

	case "resources/read":
		if !p.HasScope(auth.MCPScopeRead) {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: -32603, Message: "MCP token missing required scope 'read'"},
			}, true
		}
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || strings.TrimSpace(params.URI) == "" {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: -32602, Message: "resources/read requires uri"},
			}, true
		}
		data, err := s.readResource(ctx, p, strings.TrimSpace(params.URI))
		if err != nil {
			return rpcResponse{
				JSONRPC: "2.0",
				ID:      id,
				Error:   &rpcError{Code: -32002, Message: err.Error()},
			}, true
		}
		encoded, _ := json.MarshalIndent(data, "", "  ")
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Result: map[string]any{
				"contents": []map[string]any{
					{
						"uri":      params.URI,
						"mimeType": "application/json",
						"text":     string(encoded),
					},
				},
			},
		}, true

	default:
		if isNotification(req.ID) {
			return rpcResponse{}, false
		}
		return rpcResponse{
			JSONRPC: "2.0",
			ID:      id,
			Error:   &rpcError{Code: -32601, Message: fmt.Sprintf("unsupported MCP method %q", req.Method)},
		}, true
	}
}

func (s *Server) readResource(ctx context.Context, p *auth.MCPPrincipal, uri string) (any, error) {
	switch uri {
	case "baoan://overview":
		return s.toolGetOverview(ctx, p, json.RawMessage("{}"))
	case "baoan://projects":
		return s.toolListProjects(ctx, p, json.RawMessage("{}"))
	case "baoan://agent-vault-guide":
		return s.toolGetAgentVaultSetup(ctx, p, json.RawMessage("{}"))
	default:
		return nil, fmt.Errorf("unknown resource URI %q", uri)
	}
}

func nonEmptyID(id json.RawMessage) json.RawMessage {
	if len(strings.TrimSpace(string(id))) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func toolSuccessResponse(id json.RawMessage, payload any) rpcResponse {
	b, _ := json.MarshalIndent(payload, "", "  ")
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": string(b)},
			},
			"structuredContent": payload,
			"isError":           false,
		},
	}
}

func toolErrorResponse(id json.RawMessage, msg string) rpcResponse {
	return rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result: map[string]any{
			"content": []map[string]any{
				{"type": "text", "text": msg},
			},
			"isError": true,
		},
	}
}

func decodeArgs(raw json.RawMessage, dst any) error {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return errors.New("invalid tool arguments: " + err.Error())
	}
	return nil
}

// RegisteredToolNames returns all registered MCP tool names in deterministic sorted order (useful for security invariant tests).
func (s *Server) RegisteredToolNames() []string {
	out := append([]string(nil), s.toolOrder...)
	sort.Strings(out)
	return out
}
