package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
)

func peerFingerprint(r *http.Request) (string, bool) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", false
	}
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:]), true
}

func etag(revision int64) string { return `"` + strconv.FormatInt(revision, 10) + `"` }

func ifNoneMatch(r *http.Request, current string) bool {
	for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == current || strings.TrimPrefix(candidate, "W/") == current || candidate == "*" {
			return true
		}
	}
	return false
}
