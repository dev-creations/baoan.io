package store

import (
	"testing"
	"time"
)

func TestComputeSlidingExpiry(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	// 1. Extends forward when delta >= minStep.
	maxExp := now.Add(24 * time.Hour)
	next, changed := ComputeSlidingExpiry(now, now.Add(45*time.Minute), &maxExp, 60*time.Minute, 30*time.Second)
	if !changed || !next.Equal(now.Add(60*time.Minute)) {
		t.Fatalf("expected extension to +60m, got changed=%v next=%v", changed, next)
	}

	// 2. Throttles write when delta < minStep.
	cur := now.Add(59*time.Minute + 45*time.Second)
	next, changed = ComputeSlidingExpiry(now, cur, &maxExp, 60*time.Minute, 30*time.Second)
	if changed || !next.Equal(cur) {
		t.Fatalf("expected throttled no-op, got changed=%v next=%v", changed, next)
	}

	// 3. Clamps to hard cap maxExp.
	tightMax := now.Add(30 * time.Minute)
	next, changed = ComputeSlidingExpiry(now, now.Add(10*time.Minute), &tightMax, 60*time.Minute, 30*time.Second)
	if !changed || !next.Equal(tightMax) {
		t.Fatalf("expected clamp to tightMax (%v), got changed=%v next=%v", tightMax, changed, next)
	}

	// 4. Returns false when maxExp is already in the past or equal to now.
	pastMax := now.Add(-1 * time.Second)
	if _, changed := ComputeSlidingExpiry(now, now.Add(5*time.Minute), &pastMax, 60*time.Minute, 30*time.Second); changed {
		t.Fatal("expected no extension when maxExp is in the past")
	}

	// 5. Never shortens an existing expiration already further out than now+window.
	farCur := now.Add(2 * time.Hour)
	next, changed = ComputeSlidingExpiry(now, farCur, &maxExp, 60*time.Minute, 30*time.Second)
	if changed || !next.Equal(farCur) {
		t.Fatalf("expected no shortening, got changed=%v next=%v", changed, next)
	}

	// 6. Zero or negative window is a no-op.
	if _, changed := ComputeSlidingExpiry(now, now.Add(5*time.Minute), &maxExp, 0, time.Second); changed {
		t.Fatal("expected no-op for zero window")
	}
}
