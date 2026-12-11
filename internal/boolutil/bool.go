// Package boolutil provides small shared helpers for optional boolean fields.
package boolutil

// Value returns *value when non-nil, otherwise fallback. It exists so that
// optional contract booleans ("nil means default") are interpreted in one place
// across the domain and signer packages.
func Value(value *bool, fallback bool) bool {
	if value == nil {
		return fallback
	}
	return *value
}
