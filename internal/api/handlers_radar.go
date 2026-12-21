package api

import (
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"

	"github.com/dev-creations/baoan.io/internal/crypto"
	"github.com/dev-creations/baoan.io/internal/radar"
)

func (s *Server) handleListRadarSources(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	sources, err := s.radar.ListSources(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sources)
}

func (s *Server) handleCreateRadarSource(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name        string `json:"name"`
		Provider    string `json:"provider"`
		RepoURL     string `json:"repo_url"`
		Branch      string `json:"branch"`
		AccessToken string `json:"access_token"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	src, whSecret, err := s.radar.CreateSource(r.Context(), proj.ID, req.Name, req.Provider, req.RepoURL, req.Branch, req.AccessToken)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "radar.source.create", "radar_source", src.ID, &proj.ID, map[string]any{"name": src.Name, "provider": src.Provider, "private": src.HasAccessToken}, p.IPAddress)
	writeJSON(w, http.StatusCreated, map[string]any{
		"source":         src,
		"webhook_secret": whSecret,
		"webhook_path":   "/api/v1/radar/webhooks/" + src.Provider + "/" + src.ID,
	})
}

func (s *Server) handleUpdateRadarSource(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Name             string `json:"name"`
		RepoURL          string `json:"repo_url"`
		Branch           string `json:"branch"`
		Enabled          *bool  `json:"enabled"`
		AccessToken      string `json:"access_token"`
		ClearAccessToken bool   `json:"clear_access_token"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	src, err := s.radar.UpdateSource(r.Context(), proj.ID, r.PathValue("sourceId"), req.Name, req.RepoURL, req.Branch, req.Enabled, req.AccessToken, req.ClearAccessToken)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "radar.source.update", "radar_source", src.ID, &proj.ID, map[string]any{"name": src.Name, "private": src.HasAccessToken}, p.IPAddress)
	writeJSON(w, http.StatusOK, src)
}

func (s *Server) handleDeleteRadarSource(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	srcID := r.PathValue("sourceId")
	if err := s.radar.DeleteSource(r.Context(), proj.ID, srcID); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "radar.source.delete", "radar_source", srcID, &proj.ID, nil, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleTriggerSourceScan(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	srcID := r.PathValue("sourceId")
	matches, err := s.radar.ScanSourceForProject(r.Context(), proj.ID, srcID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "radar.source.scan", "radar_source", srcID, &proj.ID, map[string]any{"findings": len(matches)}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]any{"findings_count": len(matches), "matches": matches})
}

func (s *Server) handleListRadarRules(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	rules, err := s.radar.ListRules(r.Context(), proj.ID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) handleCreateRadarRule(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		RuleID           string  `json:"rule_id"`
		Name             string  `json:"name"`
		Pattern          string  `json:"pattern"`
		Severity         string  `json:"severity"`
		EntropyThreshold float64 `json:"entropy_threshold"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rule, err := s.radar.CreateCustomRule(r.Context(), proj.ID, req.RuleID, req.Name, req.Pattern, req.Severity, req.EntropyThreshold)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "radar.rule.create", "radar_rule", rule.ID, &proj.ID, map[string]any{"rule_id": rule.RuleID}, p.IPAddress)
	writeJSON(w, http.StatusCreated, rule)
}

func (s *Server) handleDeleteRadarRule(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "admin")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	if err := s.radar.DeleteCustomRule(r.Context(), proj.ID, r.PathValue("ruleId")); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleInlineRadarScan(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Content  string `json:"content"`
		FilePath string `json:"file_path"`
		Persist  bool   `json:"persist"`
	}
	if err := decodeJSONLimit(w, r, &req, largeMaxBodyBytes); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	matches, err := s.radar.ScanContent(r.Context(), proj.ID, nil, req.Content, req.FilePath, "", p.ActorLabel(), req.Persist)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"findings_count": len(matches), "matches": matches})
}

func (s *Server) handleReportCLIFindings(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Matches []radar.Match `json:"matches"`
	}
	if err := decodeJSONLimit(w, r, &req, largeMaxBodyBytes); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if err := s.radar.RecordFindings(r.Context(), proj.ID, nil, req.Matches); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "radar.cli.report", "project", proj.ID, &proj.ID, map[string]any{"count": len(req.Matches)}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]int{"recorded": len(req.Matches)})
}

func (s *Server) handleListRadarFindings(w http.ResponseWriter, r *http.Request) {
	proj, _, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "viewer")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	findings, err := s.radar.ListFindings(r.Context(), proj.ID, r.URL.Query().Get("status"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, findings)
}

func (s *Server) handleUpdateRadarFinding(w http.ResponseWriter, r *http.Request) {
	proj, p, code, err := s.resolveProjectAccess(r.Context(), r, "radar:manage", "editor")
	if err != nil {
		writeErr(w, code, err.Error())
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	fid := r.PathValue("findingId")
	if err := s.radar.UpdateFindingStatus(r.Context(), proj.ID, fid, req.Status, p.ActorLabel()); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.store.WriteAudit(r.Context(), p.Type, p.ActorID(), p.ActorLabel(), "radar.finding.update", "radar_finding", fid, &proj.ID, map[string]any{"status": req.Status}, p.IPAddress)
	writeJSON(w, http.StatusOK, map[string]string{"status": req.Status})
}

func (s *Server) handleGitHubWebhook(w http.ResponseWriter, r *http.Request) {
	srcID := r.PathValue("sourceId")
	src, whHash, rawSecret, err := s.radar.GetSource(r.Context(), srcID)
	if err != nil || !src.Enabled || src.Provider != "github" {
		writeErr(w, http.StatusNotFound, "source not found")
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 5<<20))

	sig := r.Header.Get("X-Hub-Signature-256")
	tok := r.Header.Get("X-Baoan-Webhook-Token")
	verified := false
	if rawSecret != "" && sig != "" && radar.VerifyGitHubSignature(rawSecret, body, sig) {
		verified = true
	} else if tok != "" && subtle.ConstantTimeCompare([]byte(crypto.HashToken(tok)), []byte(whHash)) == 1 {
		verified = true
	}
	if !verified {
		writeErr(w, http.StatusUnauthorized, "missing or invalid GitHub webhook signature")
		return
	}

	// Scan commit messages directly + enqueue full repository scan if repo_url is set
	var payload struct {
		Commits []struct {
			ID      string `json:"id"`
			Message string `json:"message"`
			Author  struct {
				Name string `json:"name"`
			} `json:"author"`
		} `json:"commits"`
	}
	_ = json.Unmarshal(body, &payload)
	for _, c := range payload.Commits {
		_, _ = s.radar.ScanContent(r.Context(), src.ProjectID, &src.ID, c.Message, "commit-message", c.ID, c.Author.Name, true)
	}
	if src.RepoURL != "" {
		_ = s.store.EnqueueJob(r.Context(), "radar.scan_source", map[string]string{"source_id": src.ID})
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": true, "source_id": src.ID})
}

func (s *Server) handleGitLabWebhook(w http.ResponseWriter, r *http.Request) {
	srcID := r.PathValue("sourceId")
	src, whHash, rawSecret, err := s.radar.GetSource(r.Context(), srcID)
	if err != nil || !src.Enabled || src.Provider != "gitlab" {
		writeErr(w, http.StatusNotFound, "source not found")
		return
	}
	tok := r.Header.Get("X-Gitlab-Token")
	verified := false
	if tok != "" {
		if rawSecret != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(rawSecret)) == 1 {
			verified = true
		} else if subtle.ConstantTimeCompare([]byte(crypto.HashToken(tok)), []byte(whHash)) == 1 {
			verified = true
		}
	}
	if !verified {
		writeErr(w, http.StatusUnauthorized, "missing or invalid GitLab webhook token")
		return
	}
	if src.RepoURL != "" {
		_ = s.store.EnqueueJob(r.Context(), "radar.scan_source", map[string]string{"source_id": src.ID})
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"queued": true, "source_id": src.ID})
}
