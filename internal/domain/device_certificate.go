package domain

import "time"

// IssuedDeviceCertificate is the named result of device mTLS certificate
// issuance. It replaces positional returns so a caller cannot swap the
// certificate, chain, fingerprint and expiry values.
type IssuedDeviceCertificate struct {
	CertPEM     string
	ChainPEM    []string
	Fingerprint string
	NotAfter    time.Time
}
