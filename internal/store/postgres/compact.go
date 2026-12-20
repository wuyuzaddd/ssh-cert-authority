package postgres

import (
	"bytes"
	"compress/flate"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf8"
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
	// compactFlateLevel trades a small amount of stored size for bounded CPU
	// on the request/linker hot path. The stream remains standard DEFLATE
	// (encoding 1), so every reader/backfill/verifier is byte-compatible.
	compactFlateLevel = flate.BestSpeed
	// compactMaxDecodedBytes bounds any single decoded value so a malformed or
	// adversarial small compressed value cannot expand without limit. It is
	// above the frozen maximum audit batch line (4/3 x 8 MiB + 256 KiB).
	compactMaxDecodedBytes = 16 << 20
)

// flateWriterPool is a bounded channel rather than sync.Pool: sync.Pool is
// cleared on every GC and recreating a flate.Writer allocates its large
// compressor tables (~0.8 MiB) on the audit request path, causing GC/latency
// spikes under load. Recycled writers are reset to io.Discard between uses.
var flateWriterPool = make(chan *flate.Writer, 16)

// flateReaderPool is likewise a bounded channel so GC does not discard reader
// state on the linker/read hot path; readers are Closed and Reset between uses.
var flateReaderPool = make(chan io.ReadCloser, 16)

func acquireFlateReader(src io.Reader) io.ReadCloser {
	select {
	case reader := <-flateReaderPool:
		if resetter, ok := reader.(flate.Resetter); ok {
			if err := resetter.Reset(src, nil); err == nil {
				return reader
			}
			_ = reader.Close()
		}
	default:
	}
	return flate.NewReader(src)
}

func releaseFlateReader(reader io.ReadCloser) {
	if reader == nil {
		return
	}
	_ = reader.Close()
	select {
	case flateReaderPool <- reader:
	default:
	}
}

func acquireFlateWriter() *flate.Writer {
	select {
	case writer := <-flateWriterPool:
		return writer
	default:
		writer, err := flate.NewWriter(io.Discard, compactFlateLevel)
		if err != nil {
			panic(err)
		}
		return writer
	}
}

func releaseFlateWriter(writer *flate.Writer) {
	writer.Reset(io.Discard)
	select {
	case flateWriterPool <- writer:
	default:
	}
}

// byteSliceWriter appends DEFLATE output directly into one slice, avoiding a
// bytes.Buffer header and result copy on every compact value.
type byteSliceWriter struct {
	b []byte
}

func (w *byteSliceWriter) Write(p []byte) (int, error) {
	w.b = append(w.b, p...)
	return len(p), nil
}

// encodeCompactValue compresses raw with DEFLATE unless the result is not
// smaller, in which case the raw bytes are stored with encoding 2. The returned
// byte slice is always non-nil so an empty value can still satisfy the compact
// column NOT NULL predicate.
func encodeCompactValue(raw []byte) ([]byte, int16, error) {
	if len(raw) == 0 {
		return []byte{}, compactEncodingRaw, nil
	}
	writer := acquireFlateWriter()
	initialCap := len(raw)/2 + 128
	if initialCap > 64<<10 {
		// Small compressed bodies are common (repetitive audit payloads);
		// avoid over-allocating half of a large batch record up front.
		initialCap = 64 << 10
	}
	out := byteSliceWriter{b: make([]byte, 0, initialCap)}
	writer.Reset(&out)
	_, writeErr := writer.Write(raw)
	closeErr := writer.Close()
	releaseFlateWriter(writer)
	if writeErr != nil {
		return nil, 0, fmt.Errorf("compress compact value: %w", writeErr)
	}
	if closeErr != nil {
		return nil, 0, fmt.Errorf("finish compact value: %w", closeErr)
	}
	if len(out.b) >= len(raw) {
		return append([]byte(nil), raw...), compactEncodingRaw, nil
	}
	return out.b, compactEncodingFlate, nil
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
		if len(legacy) > compactMaxDecodedBytes {
			return nil, fmt.Errorf("%s: legacy value exceeds %d bytes", what, compactMaxDecodedBytes)
		}
		return legacy, nil
	case compactEncodingFlate:
		if compact == nil {
			return nil, fmt.Errorf("%s: compact value is NULL", what)
		}
		source := bytes.NewReader(compact)
		reader := acquireFlateReader(source)
		decoded, err := io.ReadAll(io.LimitReader(reader, compactMaxDecodedBytes+1))
		releaseFlateReader(reader)
		if err != nil {
			return nil, fmt.Errorf("decompress %s: %w", what, err)
		}
		if len(decoded) > compactMaxDecodedBytes {
			return nil, fmt.Errorf("%s: decoded value exceeds %d bytes", what, compactMaxDecodedBytes)
		}
		if source.Len() != 0 {
			return nil, fmt.Errorf("%s: trailing data after compressed stream (%d bytes)", what, source.Len())
		}
		return decoded, nil
	case compactEncodingRaw:
		if compact == nil {
			return nil, fmt.Errorf("%s: compact value is NULL", what)
		}
		if len(compact) > compactMaxDecodedBytes {
			return nil, fmt.Errorf("%s: compact value exceeds %d bytes", what, compactMaxDecodedBytes)
		}
		return compact, nil
	default:
		return nil, fmt.Errorf("%s: unsupported compact encoding %d", what, encoding)
	}
}

func validateCompactJSON(raw []byte, what string) error {
	if !utf8.Valid(raw) {
		return fmt.Errorf("%s: decoded bytes are not valid UTF-8", what)
	}
	if !json.Valid(raw) {
		return fmt.Errorf("%s: decoded bytes are not valid JSON", what)
	}
	return nil
}

func encodeCompactPayload(raw []byte) ([]byte, int16, error) {
	return encodeCompactValue(raw)
}

func decodeCompactPayload(encoding int16, compact, legacy []byte) ([]byte, error) {
	decoded, err := decodeCompactValue(encoding, compact, legacy, "audit payload")
	if err != nil {
		return nil, err
	}
	if err := validateCompactJSON(decoded, "audit payload"); err != nil {
		return nil, err
	}
	return decoded, nil
}

func encodeCompactResponse(raw []byte) ([]byte, int16, error) {
	return encodeCompactValue(raw)
}

func decodeCompactResponse(encoding int16, compact, legacy []byte) ([]byte, error) {
	decoded, err := decodeCompactValue(encoding, compact, legacy, "idempotency response")
	if err != nil {
		return nil, err
	}
	if err := validateCompactJSON(decoded, "idempotency response"); err != nil {
		return nil, err
	}
	return decoded, nil
}

func encodeCompactCanonical(raw []byte) ([]byte, int16, error) {
	return encodeCompactValue(raw)
}

func decodeCompactCanonical(encoding int16, compact, legacy []byte) ([]byte, error) {
	decoded, err := decodeCompactValue(encoding, compact, legacy, "audit batch canonical bytes")
	if err != nil {
		return nil, err
	}
	if err := validateCompactJSON(decoded, "audit batch canonical bytes"); err != nil {
		return nil, err
	}
	return decoded, nil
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
