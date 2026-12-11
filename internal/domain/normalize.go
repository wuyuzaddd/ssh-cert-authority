package domain

import "time"

// positiveDuration returns v when it is positive, otherwise fallback. It is the
// shared clamp used by both the certificate-request and device service configs.
func positiveDuration(v, fallback time.Duration) time.Duration {
	if v <= 0 {
		return fallback
	}
	return v
}

// nonNegativeDuration returns v when it is zero or positive, otherwise fallback.
func nonNegativeDuration(v, fallback time.Duration) time.Duration {
	if v < 0 {
		return fallback
	}
	return v
}
