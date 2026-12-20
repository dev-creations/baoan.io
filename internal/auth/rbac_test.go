package auth

import "testing"

func TestRoleSatisfies(t *testing.T) {
	cases := []struct {
		actual   string
		required string
		want     bool
	}{
		{"admin", "admin", true},
		{"admin", "editor", true},
		{"admin", "viewer", true},
		{"editor", "admin", false},
		{"editor", "editor", true},
		{"editor", "viewer", true},
		{"viewer", "admin", false},
		{"viewer", "editor", false},
		{"viewer", "viewer", true},
		{"", "viewer", false},
	}
	for _, tc := range cases {
		if got := RoleSatisfies(tc.actual, tc.required); got != tc.want {
			t.Fatalf("RoleSatisfies(%q, %q) = %v, want %v", tc.actual, tc.required, got, tc.want)
		}
	}
}
