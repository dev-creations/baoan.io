package store

import "time"

// ComputeSlidingExpiry calculates the next expiration timestamp for an active
// sliding-window token or session.
//
// Invariants:
//   - Never shortens an existing expiration.
//   - Never exceeds maxExp when a hard lifetime cap is set.
//   - Throttles database writes by returning changed=false when the extension
//     gained is smaller than minStep.
func ComputeSlidingExpiry(now, currentExp time.Time, maxExp *time.Time, window, minStep time.Duration) (time.Time, bool) {
	if window <= 0 {
		return currentExp, false
	}
	if maxExp != nil && !maxExp.After(now) {
		return currentExp, false
	}
	candidate := now.Add(window)
	if maxExp != nil && candidate.After(*maxExp) {
		candidate = *maxExp
	}
	if !candidate.After(currentExp) {
		return currentExp, false
	}
	if minStep > 0 && candidate.Sub(currentExp) < minStep {
		return currentExp, false
	}
	return candidate, true
}
