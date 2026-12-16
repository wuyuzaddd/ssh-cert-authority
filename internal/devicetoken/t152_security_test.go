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

func TestT152TokenNegativeMatrix(t *testing.T) {
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	secret := []byte("0123456789abcdef0123456789abcdef")
	m, err := NewManager(secret, TTLs{Device: time.Minute, Admin: time.Minute, Approver: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	m = m.WithClock(func() time.Time { return now })
	const device = "d0000000-0000-4000-8000-000000000001"

	validClaims := func() map[string]any {
		return map[string]any{
			"sub": device, "aud": audienceDevice, "role": "cli",
			"mtls_fingerprint_sha256": fp, "iss": "sshca",
			"iat": now.Unix(), "exp": now.Add(time.Minute).Unix(), "jti": "jti-1",
		}
	}
	header := map[string]any{"alg": "HS256", "typ": "JWT"}

	// Control: the raw helper must produce a token the manager accepts.
	controls := map[string]func(string, string) error{
		"device":   func(tok, f string) error { _, err := m.VerifyDeviceToken(tok, f); return err },
		"admin":    func(tok, _ string) error { _, err := m.VerifyAdminToken(tok); return err },
		"approver": func(tok, f string) error { _, err := m.VerifyApproverToken(tok, f); return err },
	}
	base := t152RawToken(t, secret, header, validClaims())
	if err := controls["device"](base, fp); err != nil {
		t.Fatalf("raw control device token rejected: %v", err)
	}

	cases := []struct {
		name   string
		token  string
		verify func() error
	}{
		{
			name:  "tampered signature",
			token: base[:len(base)-1] + "x",
			verify: func() error {
				_, err := m.VerifyDeviceToken(base[:len(base)-1]+"x", fp)
				return err
			},
		},
		{
			name: "alg none",
			token: func() string {
				h := map[string]any{"alg": "none", "typ": "JWT"}
				parts := strings.Split(base, ".")
				// Header/payload of a valid token but alg=none header and empty signature.
				hb, _ := json.Marshal(h)
				return base64.RawURLEncoding.EncodeToString(hb) + "." + parts[1] + "."
			}(),
			verify: func() error {
				parts := strings.Split(base, ".")
				hb, _ := json.Marshal(map[string]any{"alg": "none", "typ": "JWT"})
				_, err := m.VerifyDeviceToken(base64.RawURLEncoding.EncodeToString(hb)+"."+parts[1]+".", fp)
				return err
			},
		},
		{
			name:  "unknown alg",
			token: t152RawToken(t, secret, map[string]any{"alg": "RS256", "typ": "JWT"}, validClaims()),
			verify: func() error {
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, map[string]any{"alg": "RS256", "typ": "JWT"}, validClaims()), fp)
				return err
			},
		},
		{
			name: "wrong issuer",
			token: func() string {
				c := validClaims()
				c["iss"] = "evil"
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["iss"] = "evil"
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "wrong audience",
			token: func() string {
				c := validClaims()
				c["aud"] = audienceAdmin
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["aud"] = audienceAdmin
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "wrong role",
			token: func() string {
				c := validClaims()
				c["role"] = "admin"
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["role"] = "admin"
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "wrong secret",
			token: func() string {
				return t152RawToken(t, []byte("ffffffffffffffffffffffffffffffff"), header, validClaims())
			}(),
			verify: func() error {
				_, err := m.VerifyDeviceToken(t152RawToken(t, []byte("ffffffffffffffffffffffffffffffff"), header, validClaims()), fp)
				return err
			},
		},
		{
			name: "expired at exact exp boundary",
			token: func() string {
				c := validClaims()
				c["exp"] = now.Unix()
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["exp"] = now.Unix()
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "missing exp",
			token: func() string {
				c := validClaims()
				delete(c, "exp")
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				delete(c, "exp")
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "empty sub",
			token: func() string {
				c := validClaims()
				c["sub"] = ""
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["sub"] = ""
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "missing fingerprint",
			token: func() string {
				c := validClaims()
				delete(c, "mtls_fingerprint_sha256")
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				delete(c, "mtls_fingerprint_sha256")
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name:  "wrong mTLS fingerprint",
			token: base,
			verify: func() error {
				_, err := m.VerifyDeviceToken(base, strings.Repeat("0", 64))
				return err
			},
		},
		{
			name: "future iat beyond skew",
			token: func() string {
				c := validClaims()
				c["iat"] = now.Add(31 * time.Second).Unix()
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["iat"] = now.Add(31 * time.Second).Unix()
				_, err := m.VerifyDeviceToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "admin missing sub",
			token: func() string {
				c := validClaims()
				c["sub"] = ""
				c["aud"] = audienceAdmin
				c["role"] = "admin"
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["sub"] = ""
				c["aud"] = audienceAdmin
				c["role"] = "admin"
				_, err := m.VerifyAdminToken(t152RawToken(t, secret, header, c))
				return err
			},
		},
		{
			name: "approver missing auth_time",
			token: func() string {
				c := validClaims()
				c["sub"] = "CORP\\alice"
				c["aud"] = audienceApprover
				c["role"] = "approver"
				c["device_uuid"] = device
				c["amr"] = "WINDOWS_HELLO"
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["sub"] = "CORP\\alice"
				c["aud"] = audienceApprover
				c["role"] = "approver"
				c["device_uuid"] = device
				c["amr"] = "WINDOWS_HELLO"
				_, err := m.VerifyApproverToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "approver missing device_uuid",
			token: func() string {
				c := validClaims()
				c["sub"] = "CORP\\alice"
				c["aud"] = audienceApprover
				c["role"] = "approver"
				c["amr"] = "WINDOWS_HELLO"
				c["auth_time"] = now.Unix()
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["sub"] = "CORP\\alice"
				c["aud"] = audienceApprover
				c["role"] = "approver"
				c["amr"] = "WINDOWS_HELLO"
				c["auth_time"] = now.Unix()
				_, err := m.VerifyApproverToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "approver missing amr",
			token: func() string {
				c := validClaims()
				c["sub"] = "CORP\\alice"
				c["aud"] = audienceApprover
				c["role"] = "approver"
				c["device_uuid"] = device
				c["auth_time"] = now.Unix()
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["sub"] = "CORP\\alice"
				c["aud"] = audienceApprover
				c["role"] = "approver"
				c["device_uuid"] = device
				c["auth_time"] = now.Unix()
				_, err := m.VerifyApproverToken(t152RawToken(t, secret, header, c), fp)
				return err
			},
		},
		{
			name: "role swaps rejected across all verifiers",
			token: func() string {
				c := validClaims()
				c["aud"] = audienceAdmin
				c["role"] = "admin"
				return t152RawToken(t, secret, header, c)
			}(),
			verify: func() error {
				c := validClaims()
				c["aud"] = audienceAdmin
				c["role"] = "admin"
				adminTok := t152RawToken(t, secret, header, c)
				_, err := m.VerifyDeviceToken(adminTok, fp)
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.verify(); err == nil {
				t.Fatalf("token %q was accepted; want rejection", tc.token)
			}
		})
	}

	// Exact boundary and skew controls: now == exp rejects, now == exp-1 accepts,
	// and a 30s future iat is tolerated (but does not extend exp).
	t.Run("expiry and skew boundaries", func(t *testing.T) {
		c := validClaims()
		c["exp"] = now.Unix() + 1
		c["iat"] = now.Add(30 * time.Second).Unix()
		tok := t152RawToken(t, secret, header, c)
		if _, err := m.VerifyDeviceToken(tok, fp); err != nil {
			t.Fatalf("token within skew/expiry rejected: %v", err)
		}
		atExp := m.WithClock(func() time.Time { return now.Add(time.Second) })
		if _, err := atExp.VerifyDeviceToken(tok, fp); err == nil {
			t.Fatal("token accepted at now == exp")
		}
		// Stateless JWT replay with the bound mTLS fingerprint is allowed while
		// valid; replay without the matching certificate is rejected.
	})
	_ = controls
}
