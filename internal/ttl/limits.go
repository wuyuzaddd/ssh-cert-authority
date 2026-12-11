// Package ttl is the single source of truth for certificate lifetime limits.
//
// The contract fixes standard certificates at a 5 minute default and a 15
// minute hard maximum, and BreakGlass cache certificates at a 24 hour default
// and a 7 day hard maximum. Config parsing, policy evaluation, domain clamping
// and certificate encoding must all reference these values instead of repeating
// their own copies.
package ttl

import "time"

const (
	// StandardDefault is the default standard certificate lifetime (5 minutes).
	StandardDefault = 5 * time.Minute
	// StandardMin is the minimum accepted standard certificate lifetime.
	StandardMin = 60 * time.Second
	// StandardMax is the absolute contract maximum for standard certificates.
	StandardMax = 60 * time.Minute

	// BreakGlassDefault is the default pre-issued offline cache lifetime (24h).
	BreakGlassDefault = 24 * time.Hour
	// BreakGlassMin is the minimum accepted cache certificate lifetime.
	BreakGlassMin = 5 * time.Minute
	// BreakGlassMax is the absolute contract maximum for cache certificates.
	BreakGlassMax = 7 * 24 * time.Hour
)
