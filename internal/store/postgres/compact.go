package postgres

import (
	"bytes"
	"compress/flate"
	"fmt"
	"io"
	"sync"
)

// Compact internal storage encodings for JSON/text payloads stored by the CA.
// Encoding 0 is the legacy JSONB/bytea column representation kept readable for
// rows written before migration 0026 and by mixed-version writers. Encoding 1
// is raw DEFLATE and encoding 2 is an uncompressed byte slice when compression
// would not make the value smaller.
const (
	compactEncodingLegacy  int16 = 0
	compactEncodingFlate   int16 = 1
	compactEncodingRaw     int16 = 2
	compactMaxLastErrorLen       = 2000
)

var (
	flateWriterPool = sync.Pool{
		New: func() any {
			writer, err := flate.NewWriter(io.Discard, flate.DefaultCompression)
			if err != nil {
				panic(err)
			}
			return writer
		},
	}
	flateReaderPool = sync.Pool{}
)

// encodeCompactValue compresses raw with DEFLATE unless the result is not
// smaller, in which case the raw bytes are stored with encoding 2. The returned
// byte slice is always non-nil so an empty value can still satisfy the compact
// column NOT NULL predicate.
func encodeCompactValue(raw []byte) ([]byte, int16, error) {
	if len(raw) == 0 {
		return []byte{}, compactEncodingRaw, nil
	}
	writer := flateWriterPool.Get().(*flate.Writer)
	var buf bytes.Buffer
	buf.Grow(len(raw) / 2)
	writer.Reset(&buf)
	_, writeErr := writer.Write(raw)
	closeErr := writer.Close()
	writer.Reset(io.Discard)
	flateWriterPool.Put(writer)
	if writeErr != nil {
		return nil, 0, fmt.Errorf("compress compact value: %w", writeErr)
	}
	if closeErr != nil {
		return nil, 0, fmt.Errorf("finish compact value: %w", closeErr)
	}
	if buf.Len() >= len(raw) {
		return append([]byte(nil), raw...), compactEncodingRaw, nil
	}
	return append([]byte(nil), buf.Bytes()...), compactEncodingFlate, nil
}

// decodeCompactValue decodes one stored compact/legacy value. Encoding 0 falls
// back to the legacy column bytes (JSONB text for audit payloads and idempotency
// responses, raw bytes for batch canonical payloads).
func decodeCompactValue(encoding int16, compact, legacy []byte, what string) ([]byte, error) {
	switch encoding {
	case compactEncodingLegacy:
		if legacy == nil {
			return nil, fmt.Errorf("%s: legacy value is NULL", what)
		}
		return legacy, nil
	case compactEncodingFlate:
		if compact == nil {
			return nil, fmt.Errorf("%s: compact value is NULL", what)
		}
		var reader io.ReadCloser
		if pooled := flateReaderPool.Get(); pooled != nil {
			reader = pooled.(io.ReadCloser)
			if resetter, ok := reader.(flate.Resetter); ok {
				if err := resetter.Reset(bytes.NewReader(compact), nil); err != nil {
					flateReaderPool.Put(reader)
					return nil, fmt.Errorf("reset %s reader: %w", what, err)
				}
			} else {
				reader = flate.NewReader(bytes.NewReader(compact))
			}
		} else {
			reader = flate.NewReader(bytes.NewReader(compact))
		}
		decoded, err := io.ReadAll(reader)
		if closeErr := reader.Close(); err == nil {
			err = closeErr
		}
		// flate readers can be Reset after Close; keep the allocation pooled.
		flateReaderPool.Put(reader)
		if err != nil {
			return nil, fmt.Errorf("decompress %s: %w", what, err)
		}
		return decoded, nil
	case compactEncodingRaw:
		if compact == nil {
			return nil, fmt.Errorf("%s: compact value is NULL", what)
		}
		return compact, nil
	default:
		return nil, fmt.Errorf("%s: unsupported compact encoding %d", what, encoding)
	}
}

func encodeCompactPayload(raw []byte) ([]byte, int16, error) {
	return encodeCompactValue(raw)
}

func decodeCompactPayload(encoding int16, compact, legacy []byte) ([]byte, error) {
	return decodeCompactValue(encoding, compact, legacy, "audit payload")
}

func encodeCompactResponse(raw []byte) ([]byte, int16, error) {
	return encodeCompactValue(raw)
}

func decodeCompactResponse(encoding int16, compact, legacy []byte) ([]byte, error) {
	return decodeCompactValue(encoding, compact, legacy, "idempotency response")
}

func encodeCompactCanonical(raw []byte) ([]byte, int16, error) {
	return encodeCompactValue(raw)
}

func decodeCompactCanonical(encoding int16, compact, legacy []byte) ([]byte, error) {
	return decodeCompactValue(encoding, compact, legacy, "audit batch canonical bytes")
}

func truncateLastError(reason string) string {
	if len(reason) > compactMaxLastErrorLen {
		return reason[:compactMaxLastErrorLen]
	}
	return reason
}

// DecodeStoredAuditPayload decodes an audit_events payload from its legacy
// JSONB or compact column. It is exported for migration/upgrade verification
// helpers and CLI tooling.
func DecodeStoredAuditPayload(encoding int16, compact, legacy []byte) ([]byte, error) {
	return decodeCompactPayload(encoding, compact, legacy)
}

// EncodeStoredAuditPayload encodes a raw audit payload using the same compact
// format as the repository store.
func EncodeStoredAuditPayload(raw []byte) ([]byte, int16, error) {
	return encodeCompactPayload(raw)
}

// DecodeStoredAuditCanonical decodes audit_batches canonical bytes.
func DecodeStoredAuditCanonical(encoding int16, compact, legacy []byte) ([]byte, error) {
	return decodeCompactCanonical(encoding, compact, legacy)
}

// EncodeStoredAuditCanonical encodes audit_batches canonical bytes.
func EncodeStoredAuditCanonical(raw []byte) ([]byte, int16, error) {
	return encodeCompactCanonical(raw)
}

// DecodeStoredIdempotencyResponse decodes an idempotency response body.
func DecodeStoredIdempotencyResponse(encoding int16, compact, legacy []byte) ([]byte, error) {
	return decodeCompactResponse(encoding, compact, legacy)
}

// EncodeStoredIdempotencyResponse encodes an idempotency response body.
func EncodeStoredIdempotencyResponse(raw []byte) ([]byte, int16, error) {
	return encodeCompactResponse(raw)
}
