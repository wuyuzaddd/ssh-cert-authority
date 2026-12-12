package domain

import "slices"

// AppendUnique appends value unless it is already present, preserving the
// original order. It is the single shared helper for the request's
// Policy_Reasons list so the domain service and the API layer cannot drift on
// duplicate handling. Nil values are valid and behave like an empty list.
func AppendUnique(values []string, value string) []string {
	if slices.Contains(values, value) {
		return values
	}
	return append(values, value)
}
