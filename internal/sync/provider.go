package sync

import (
	"context"
	"sort"
)

type SelectOption struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

type FieldSpec struct {
	Name        string         `json:"name"`
	Label       string         `json:"label"`
	Type        string         `json:"type"` // text | password | url | select
	Required    bool           `json:"required"`
	Placeholder string         `json:"placeholder,omitempty"`
	Secret      bool           `json:"secret,omitempty"`
	Options     []SelectOption `json:"options,omitempty"`
	Default     string         `json:"default,omitempty"`
}

type ProviderMeta struct {
	ID               string      `json:"id"`
	Name             string      `json:"name"`
	Description      string      `json:"description"`
	ConnectionFields []FieldSpec `json:"connection_fields"`
	TargetFields     []FieldSpec `json:"target_fields"`
	SupportsFetch    bool        `json:"supports_fetch"`
}

type SecretDiff struct {
	Added     []string `json:"added"`
	Updated   []string `json:"updated"`
	Deleted   []string `json:"deleted"`
	Unchanged []string `json:"unchanged"`
}

// ComputeDiff computes key-level diff without ever leaking secret values into diff logs.
func ComputeDiff(source map[string]string, remote map[string]string, deleteRemoved bool, remoteKnown bool) SecretDiff {
	diff := SecretDiff{
		Added:     []string{},
		Updated:   []string{},
		Deleted:   []string{},
		Unchanged: []string{},
	}
	if !remoteKnown {
		for k := range source {
			diff.Added = append(diff.Added, k)
		}
		sort.Strings(diff.Added)
		return diff
	}

	for k, sv := range source {
		rv, exists := remote[k]
		if !exists {
			diff.Added = append(diff.Added, k)
		} else if rv == "" || rv != sv {
			// Many remote APIs (GitHub/Cloudflare) only return key names, not values -> mark as updated.
			diff.Updated = append(diff.Updated, k)
		} else {
			diff.Unchanged = append(diff.Unchanged, k)
		}
	}
	if deleteRemoved {
		for k := range remote {
			if _, exists := source[k]; !exists {
				diff.Deleted = append(diff.Deleted, k)
			}
		}
	}
	sort.Strings(diff.Added)
	sort.Strings(diff.Updated)
	sort.Strings(diff.Deleted)
	sort.Strings(diff.Unchanged)
	return diff
}

// Provider is the extensible plugin interface for unlimited Baoan Secret Syncs.
type Provider interface {
	Meta() ProviderMeta
	ValidateConnection(ctx context.Context, connCfg map[string]any) error
	FetchRemote(ctx context.Context, connCfg, targetCfg map[string]any) (map[string]string, bool, error)
	Push(ctx context.Context, connCfg, targetCfg map[string]any, source map[string]string, diff SecretDiff, deleteRemoved bool) error
}

// TargetValidator is optionally implemented by providers that validate target_config
// eagerly when a sync is created or updated.
type TargetValidator interface {
	ValidateTarget(targetCfg map[string]any) error
}

func strVal(m map[string]any, k string) string {
	if m == nil {
		return ""
	}
	v, ok := m[k]
	if !ok || v == nil {
		return ""
	}
	s, _ := v.(string)
	return s
}
