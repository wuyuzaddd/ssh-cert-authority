package devicetoken

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// t152DecodeParts decodes the unverified JOSE header and payload of a token.
// These are security tests, not production verification.
func t152DecodeParts(t *testing.T, token string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("token has %d parts, want 3", len(parts))
	}
	decode := func(part string) map[string]any {
		raw, err := base64.RawURLEncoding.DecodeString(part)
		if err != nil {
			t.Fatalf("decode token part: %v", err)
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("parse token part: %v", err)
		}
		return out
	}
	return decode(parts[0]), decode(parts[1])
}

// t152TamperSignature changes a significant (non-padding) bit of the final
// base64url character so the token is deterministically different regardless
// of the random signature's last character.
func t152TamperSignature(t *testing.T, token string) string {
	t.Helper()
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	idx := strings.IndexByte(alphabet, token[len(token)-1])
	if idx < 0 {
		t.Fatalf("token has invalid base64url final character: %q", token[len(token)-1])
	}
	return token[:len(token)-1] + string(alphabet[(idx+4)%len(alphabet)])
}

func t152RawToken(t *testing.T, secret []byte, header map[string]any, claims map[string]any) string {
	t.Helper()
	encode := func(value any) string {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	headerPart := encode(header)
	payloadPart := encode(claims)
	if header["alg"] == "none" {
		return headerPart + "." + payloadPart + "."
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(headerPart + "." + payloadPart))
	return headerPart + "." + payloadPart + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestT152IssuedTokenClaimsMatchSecurityBaseline(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	ttls := TTLs{Device: 15 * time.Minute, Admin: 10 * time.Minute, Approver: 5 * time.Minute}
	m, err := NewManager([]byte("0123456789abcdef0123456789abcdef"), ttls)
	if err != nil {
		t.Fatal(err)
	}
	m = m.WithClock(func() time.Time { return now })

	const (
		device = "d0000000-0000-4000-8000-000000000001"
		admin  = "admin@corp.example.com"
	)
	deviceToken, _, err := m.IssueDeviceToken(device, fp)
	if err != nil {
		t.Fatal(err)
	}
	adminToken, _, err := m.IssueAdminToken(admin)
	if err != nil {
		t.Fatal(err)
	}
	approverToken, _, err := m.IssueApproverToken("CORP\\alice", device, "WINDOWS_HELLO", fp)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("device token", func(t *testing.T) {
		header, claims := t152DecodeParts(t, deviceToken)
		if header["alg"] != "HS256" || header["typ"] != "JWT" {
			t.Fatalf("header = %v", header)
		}
		want := map[string]any{
			"sub": device, "aud": audienceDevice, "role": "cli", "iss": "sshca",
		}
		for key, value := range want {
			if claims[key] != value {
				t.Fatalf("claims[%s] = %v, want %v", key, claims[key], value)
			}
		}
		if claims["mtls_fingerprint_sha256"] != fp {
			t.Fatalf("mtls fingerprint claim = %v, want %s", claims["mtls_fingerprint_sha256"], fp)
		}
		if int64(claims["exp"].(float64)) != now.Add(ttls.Device).Unix() {
			t.Fatalf("exp = %v, want %d", claims["exp"], now.Add(ttls.Device).Unix())
		}
		if int64(claims["iat"].(float64)) != now.Unix() {
			t.Fatalf("iat = %v, want %d", claims["iat"], now.Unix())
		}
		if jti, _ := claims["jti"].(string); jti == "" {
			t.Fatal("device token missing jti")
		}
		if _, present := claims["auth_time"]; present {
			t.Fatal("device token unexpectedly carries approver auth_time")
		}
	})

	t.Run("admin token", func(t *testing.T) {
		_, claims := t152DecodeParts(t, adminToken)
		for key, value := range map[string]any{
			"sub": admin, "aud": audienceAdmin, "role": "admin", "iss": "sshca",
		} {
			if claims[key] != value {
				t.Fatalf("claims[%s] = %v, want %v", key, claims[key], value)
			}
		}
		if int64(claims["exp"].(float64)) != now.Add(ttls.Admin).Unix() {
			t.Fatalf("exp = %v, want %d", claims["exp"], now.Add(ttls.Admin).Unix())
		}
	})

	t.Run("approver token", func(t *testing.T) {
		_, claims := t152DecodeParts(t, approverToken)
		for key, value := range map[string]any{
			"sub": "CORP\\alice", "aud": audienceApprover, "role": "approver",
			"iss": "sshca", "device_uuid": device, "amr": "WINDOWS_HELLO",
			"mtls_fingerprint_sha256": fp,
		} {
			if claims[key] != value {
				t.Fatalf("claims[%s] = %v, want %v", key, claims[key], value)
			}
		}
		if int64(claims["auth_time"].(float64)) != now.Unix() {
			t.Fatalf("approver auth_time = %v, want %d", claims["auth_time"], now.Unix())
		}
		if int64(claims["exp"].(float64)) != now.Add(ttls.Approver).Unix() {
			t.Fatalf("exp = %v, want %d", claims["exp"], now.Add(ttls.Approver).Unix())
		}
	})
}

// TestT152TokenNegativeMatrix covers the complete negative matrix for device,
// admin and approver tokens: expiry, tampering, issuer, audience, role,
// missing claims, fingerprint binding, future auth_time for approvers, and
// cross-role replay across every verifier.
func TestT152TokenNegativeMatrix(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	secret := []byte("0123456789abcdef0123456789abcdef")
	wrongSecret := []byte("ffffffffffffffffffffffffffffffff")
	m, err := NewManager(secret, TTLs{Device: time.Minute, Admin: time.Minute, Approver: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	m = m.WithClock(func() time.Time { return now })

	const device = "d0000000-0000-4000-8000-000000000001"
	header := map[string]any{"alg": "HS256", "typ": "JWT"}

	deviceClaims := func() map[string]any {
		return map[string]any{
			"sub": device, "aud": audienceDevice, "role": "cli",
			"mtls_fingerprint_sha256": fp, "iss": "sshca",
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "jti-device",
		}
	}
	adminClaims := func() map[string]any {
		return map[string]any{
			"sub": "admin@corp.example.com", "aud": audienceAdmin, "role": "admin",
			"iss": "sshca", "iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "jti-admin",
		}
	}
	approverClaims := func() map[string]any {
		return map[string]any{
			"sub": "CORP\\alice", "aud": audienceApprover, "role": "approver",
			"device_uuid": device, "amr": "WINDOWS_HELLO",
			"auth_time": now.Unix(), "mtls_fingerprint_sha256": fp, "iss": "sshca",
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "jti-approver",
		}
	}

	roleCases := []struct {
		name       string
		claims     func() map[string]any
		verify     func(token string) error
		otherAud   string
		otherRole  string
		futureTime string
	}{
		{
			name:   "device",
			claims: deviceClaims,
			verify: func(token string) error {
				_, err := m.VerifyDeviceToken(token, fp)
				return err
			},
			otherAud:  audienceAdmin,
			otherRole: "admin",
		},
		{
			name:   "admin",
			claims: adminClaims,
			verify: func(token string) error {
				_, err := m.VerifyAdminToken(token)
				return err
			},
			otherAud:  audienceApprover,
			otherRole: "approver",
		},
		{
			name:   "approver",
			claims: approverClaims,
			verify: func(token string) error {
				_, err := m.VerifyApproverToken(token, fp)
				return err
			},
			otherAud:  audienceAdmin,
			otherRole: "cli",
		},
	}

	for _, role := range roleCases {
		t.Run(role.name+" token matrix", func(t *testing.T) {
			baseClaims := role.claims()
			base := t152RawToken(t, secret, header, baseClaims)
			if err := role.verify(base); err != nil {
				t.Fatalf("%s control token rejected: %v", role.name, err)
			}

			tampered := t152TamperSignature(t, base)
			algNoneHeader, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
			algNoneParts := strings.Split(base, ".")
			algNone := base64.RawURLEncoding.EncodeToString(algNoneHeader) + "." + algNoneParts[1] + "."

			cases := []struct {
				name  string
				token string
			}{
				{name: "expired now >= exp", token: t152RawToken(t, secret, header, func() map[string]any {
					c := role.claims()
					c["exp"] = now.Unix()
					return c
				}())},
				{name: "tampered signature", token: tampered},
				{name: "alg none", token: algNone},
				{name: "unknown alg", token: t152RawToken(t, secret, map[string]any{"alg": "RS256", "typ": "JWT"}, role.claims())},
				{name: "wrong secret", token: t152RawToken(t, wrongSecret, header, role.claims())},
				{name: "wrong issuer", token: t152RawToken(t, secret, header, func() map[string]any {
					c := role.claims()
					c["iss"] = "evil"
					return c
				}())},
				{name: "wrong audience", token: t152RawToken(t, secret, header, func() map[string]any {
					c := role.claims()
					c["aud"] = role.otherAud
					return c
				}())},
				{name: "wrong role", token: t152RawToken(t, secret, header, func() map[string]any {
					c := role.claims()
					c["role"] = role.otherRole
					return c
				}())},
				{name: "missing exp", token: t152RawToken(t, secret, header, func() map[string]any {
					c := role.claims()
					delete(c, "exp")
					return c
				}())},
				{name: "missing sub", token: t152RawToken(t, secret, header, func() map[string]any {
					c := role.claims()
					delete(c, "sub")
					return c
				}())},
				{name: "future iat beyond skew", token: t152RawToken(t, secret, header, func() map[string]any {
					c := role.claims()
					c["iat"] = now.Add(31 * time.Second).Unix()
					return c
				}())},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					if err := role.verify(tc.token); err == nil {
						t.Fatalf("%s token accepted; want rejection", tc.name)
					}
				})
			}
		})
	}

	t.Run("role-specific missing and binding claims", func(t *testing.T) {
		cases := []struct {
			name  string
			token string
		}{
			{name: "device missing fingerprint", token: t152RawToken(t, secret, header, func() map[string]any {
				c := deviceClaims()
				delete(c, "mtls_fingerprint_sha256")
				return c
			}())},
			{name: "approver missing auth_time", token: t152RawToken(t, secret, header, func() map[string]any {
				c := approverClaims()
				delete(c, "auth_time")
				return c
			}())},
			{name: "approver missing device_uuid", token: t152RawToken(t, secret, header, func() map[string]any {
				c := approverClaims()
				delete(c, "device_uuid")
				return c
			}())},
			{name: "approver missing amr", token: t152RawToken(t, secret, header, func() map[string]any {
				c := approverClaims()
				delete(c, "amr")
				return c
			}())},
			{name: "approver missing fingerprint", token: t152RawToken(t, secret, header, func() map[string]any {
				c := approverClaims()
				delete(c, "mtls_fingerprint_sha256")
				return c
			}())},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				var err error
				switch tc.name {
				case "device missing fingerprint":
					_, err = m.VerifyDeviceToken(tc.token, fp)
				default:
					_, err = m.VerifyApproverToken(tc.token, fp)
				}
				if err == nil {
					t.Fatalf("%s accepted; want rejection", tc.name)
				}
			})
		}

		if _, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, deviceClaims()), strings.Repeat("0", 64)); err == nil {
			t.Fatal("device token accepted with a different mTLS fingerprint")
		}
		if _, err := m.VerifyApproverToken(t152RawToken(t, secret, header, approverClaims()), strings.Repeat("0", 64)); err == nil {
			t.Fatal("approver token accepted with a different mTLS fingerprint")
		}
	})

	t.Run("approver future auth_time rejected", func(t *testing.T) {
		c := approverClaims()
		c["auth_time"] = now.Add(31 * time.Second).Unix()
		token := t152RawToken(t, secret, header, c)
		if _, err := m.VerifyApproverToken(token, fp); err == nil {
			t.Fatal("approver token with future auth_time beyond skew was accepted")
		}
		// A future auth_time within the allowed 30s skew remains acceptable.
		c = approverClaims()
		c["auth_time"] = now.Add(30 * time.Second).Unix()
		if _, err := m.VerifyApproverToken(t152RawToken(t, secret, header, c), fp); err != nil {
			t.Fatalf("approver token within auth_time skew rejected: %v", err)
		}
	})

	t.Run("cross-role swaps rejected across all verifiers", func(t *testing.T) {
		deviceToken, _, err := m.IssueDeviceToken(device, fp)
		if err != nil {
			t.Fatal(err)
		}
		adminToken, _, err := m.IssueAdminToken("admin@corp.example.com")
		if err != nil {
			t.Fatal(err)
		}
		approverToken, _, err := m.IssueApproverToken("CORP\\alice", device, "WINDOWS_HELLO", fp)
		if err != nil {
			t.Fatal(err)
		}
		swaps := []struct {
			name   string
			token  string
			verify func() error
		}{
			{"device as admin", deviceToken, func() error { _, err := m.VerifyAdminToken(deviceToken); return err }},
			{"device as approver", deviceToken, func() error { _, err := m.VerifyApproverToken(deviceToken, fp); return err }},
			{"admin as device", adminToken, func() error { _, err := m.VerifyDeviceToken(adminToken, fp); return err }},
			{"admin as approver", adminToken, func() error { _, err := m.VerifyApproverToken(adminToken, fp); return err }},
			{"approver as device", approverToken, func() error { _, err := m.VerifyDeviceToken(approverToken, fp); return err }},
			{"approver as admin", approverToken, func() error { _, err := m.VerifyAdminToken(approverToken); return err }},
		}
		for _, tc := range swaps {
			t.Run(tc.name, func(t *testing.T) {
				if err := tc.verify(); err == nil {
					t.Fatalf("%s was accepted; want rejection", tc.name)
				}
			})
		}
	})

	// Exact boundary and skew controls: now == exp rejects, now == exp-1 accepts,
	// and a 30s future iat is tolerated (but does not extend exp).
	t.Run("expiry and skew boundaries", func(t *testing.T) {
		for _, role := range roleCases {
			t.Run(role.name, func(t *testing.T) {
				m.WithClock(func() time.Time { return now })
				c := role.claims()
				c["exp"] = now.Unix() + 1
				c["iat"] = now.Add(30 * time.Second).Unix()
				tok := t152RawToken(t, secret, header, c)
				if err := role.verify(tok); err != nil {
					t.Fatalf("%s token within skew/expiry rejected: %v", role.name, err)
				}
				m.WithClock(func() time.Time { return now.Add(time.Second) })
				if err := role.verify(tok); err == nil {
					t.Fatalf("%s token accepted at now == exp", role.name)
				}
				m.WithClock(func() time.Time { return now })
			})
		}
	})
}
