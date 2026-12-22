package vault

import "testing"

func TestNormalizeSecretUsageScope(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", SecretUsageRuntime, false},
		{"  ", SecretUsageRuntime, false},
		{"runtime", SecretUsageRuntime, false},
		{"RUNTIME", SecretUsageRuntime, false},
		{"build", SecretUsageBuild, false},
		{" Build ", SecretUsageBuild, false},
		{"both", SecretUsageBoth, false},
		{"BOTH", SecretUsageBoth, false},
		{"all", "", true},
		{"ci", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeSecretUsageScope(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeSecretUsageScope(%q): expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeSecretUsageScope(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeSecretUsageScope(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeSyncSecretScope(t *testing.T) {
	tests := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", SyncScopeAll, false},
		{"all", SyncScopeAll, false},
		{"ALL", SyncScopeAll, false},
		{"runtime", SyncScopeRuntime, false},
		{" build ", SyncScopeBuild, false},
		{"both", "", true},
		{"invalid", "", true},
	}
	for _, tc := range tests {
		got, err := NormalizeSyncSecretScope(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("NormalizeSyncSecretScope(%q): expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("NormalizeSyncSecretScope(%q): unexpected error: %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("NormalizeSyncSecretScope(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestMatchesSyncSecretScope(t *testing.T) {
	tests := []struct {
		usage string
		sync  string
		want  bool
	}{
		// All secrets sync includes everything
		{"", "all", true},
		{"runtime", "all", true},
		{"build", "all", true},
		{"both", "all", true},
		{"build", "", true},

		// Runtime-only sync includes runtime and both, excludes build
		{"", "runtime", true},
		{"runtime", "runtime", true},
		{"both", "runtime", true},
		{"build", "runtime", false},

		// Build-only sync includes build and both, excludes runtime
		{"", "build", false},
		{"runtime", "build", false},
		{"build", "build", true},
		{"both", "build", true},

		// Unknown sync scope rejects
		{"runtime", "unknown", false},
	}
	for _, tc := range tests {
		got := MatchesSyncSecretScope(tc.usage, tc.sync)
		if got != tc.want {
			t.Errorf("MatchesSyncSecretScope(%q, %q) = %v, want %v", tc.usage, tc.sync, got, tc.want)
		}
	}
}
