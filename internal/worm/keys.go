package worm

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

// DeviceKeyring resolves a contract device UUID to every public key that may
// have signed its batches. Keeping a list per device is what makes key rotation
// verifiable: old and new keys can both be present, and a batch signed by either
// one verifies. signature.key_id is the device UUID, never a key fingerprint.
type DeviceKeyring struct {
	keys map[string][]string
}

// NewDeviceKeyring copies keys into a keyring. Device UUIDs are matched
// case-insensitively; PEM values are kept as supplied.
func NewDeviceKeyring(keys map[string][]string) *DeviceKeyring {
	ring := &DeviceKeyring{keys: make(map[string][]string, len(keys))}
	for deviceUUID, pems := range keys {
		for _, publicKeyPEM := range pems {
			ring.Add(deviceUUID, publicKeyPEM)
		}
	}
	return ring
}

// Add registers one public key for a device. Rotation appends another key.
func (k *DeviceKeyring) Add(deviceUUID, publicKeyPEM string) {
	if k.keys == nil {
		k.keys = make(map[string][]string)
	}
	if strings.TrimSpace(publicKeyPEM) == "" {
		return
	}
	normalized := normalizeDeviceUUID(deviceUUID)
	k.keys[normalized] = append(k.keys[normalized], publicKeyPEM)
}

// Lookup returns the candidate keys for a device. It is the audit.DeviceKeyLookup
// shape, so the verifier calls it with header.DeviceUUID (signature.key_id). A
// missing device is an explicit error rather than an unverifiable signature.
func (k *DeviceKeyring) Lookup(deviceUUID string) ([]string, error) {
	keys := k.keys[normalizeDeviceUUID(deviceUUID)]
	if len(keys) == 0 {
		return nil, fmt.Errorf("missing public key for device_uuid %q", deviceUUID)
	}
	return append([]string(nil), keys...), nil
}

// LookupFunc adapts the keyring to audit.DeviceKeyLookup.
func (k *DeviceKeyring) LookupFunc() audit.DeviceKeyLookup {
	return k.Lookup
}

// LoadDeviceKeyDirectory builds a keyring from an operator-managed directory.
// Two layouts are accepted, and both may be mixed:
//
//	<dir>/<device-uuid>.pem              one or more PEM PUBLIC KEY blocks
//	<dir>/<device-uuid>-<label>.pem      another key for the same device
//	<dir>/<device-uuid>/*.pem            one file per key (rotation)
//
// The UUID must be the file-name prefix or the subdirectory name. Files may
// contain several concatenated PEM blocks; every PUBLIC KEY block is added to
// that device's candidate list. An unreadable or malformed key file is an
// error, so a missing key cannot silently look like a failed signature.
func LoadDeviceKeyDirectory(dir string) (*DeviceKeyring, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read device key directory: %w", err)
	}
	ring := NewDeviceKeyring(nil)
	loaded := 0
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		path := filepath.Join(dir, name)
		if entry.IsDir() {
			deviceUUID, ok := deviceUUIDName(name)
			if !ok {
				return nil, fmt.Errorf("device key directory %q is not named for a device UUID", name)
			}
			files, err := os.ReadDir(path)
			if err != nil {
				return nil, fmt.Errorf("read device key directory %s: %w", name, err)
			}
			for _, file := range files {
				if file.IsDir() || strings.HasPrefix(file.Name(), ".") {
					continue
				}
				keys, err := readPublicKeyPEMs(filepath.Join(path, file.Name()))
				if err != nil {
					return nil, err
				}
				for _, key := range keys {
					ring.Add(deviceUUID, key)
					loaded++
				}
			}
			continue
		}
		deviceUUID, ok := deviceUUIDName(name)
		if !ok {
			return nil, fmt.Errorf("device key file %q is not named for a device UUID", name)
		}
		keys, err := readPublicKeyPEMs(path)
		if err != nil {
			return nil, err
		}
		for _, key := range keys {
			ring.Add(deviceUUID, key)
			loaded++
		}
	}
	if loaded == 0 {
		return nil, fmt.Errorf("device key directory %s contains no public keys", dir)
	}
	return ring, nil
}

var deviceUUIDPrefix = regexp.MustCompile(`(?i)^([0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})(?:[._-].*)?$`)

// deviceUUIDName extracts a canonical device UUID from a file or directory
// name. "uuid.pem", "uuid-old.pem" and "uuid" all name the same device.
func deviceUUIDName(name string) (string, bool) {
	match := deviceUUIDPrefix.FindStringSubmatch(name)
	if match == nil {
		return "", false
	}
	return normalizeDeviceUUID(match[1]), true
}

func normalizeDeviceUUID(deviceUUID string) string {
	return strings.ToLower(strings.TrimSpace(deviceUUID))
}

func readPublicKeyPEMs(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read device public key %s: %w", path, err)
	}
	var keys []string
	rest := raw
	for {
		block, remaining := pem.Decode(rest)
		if block == nil {
			break
		}
		rest = remaining
		if block.Type != "PUBLIC KEY" {
			continue
		}
		if _, err := x509.ParsePKIXPublicKey(block.Bytes); err != nil {
			return nil, fmt.Errorf("parse device public key %s: %w", path, err)
		}
		keys = append(keys, string(pem.EncodeToMemory(block)))
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("device public key file %s contains no PUBLIC KEY PEM block", path)
	}
	return keys, nil
}
