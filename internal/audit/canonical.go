package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalJSON returns the RFC 8785 JSON Canonicalization Scheme (JCS)
// representation of raw JSON. It is the canonical byte string used by the S7
// audit hash chain and the T58 batch hash/signature rules: UTF-8, object keys
// sorted by UTF-16 code units, no insignificant whitespace, ECMAScript number
// formatting and minimal string escaping.
//
// Duplicate object keys are rejected instead of silently last-winning, and a
// trailing JSON value is an error. callers can rely on one raw document mapping
// to exactly one canonical byte string.
func CanonicalJSON(raw []byte) ([]byte, error) {
	value, err := decodeCanonicalValue(raw)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CanonicalizeValue canonicalizes a value already decoded by encoding/json
// with Decoder.UseNumber (or the subset of Go scalar types documented by
// writeCanonicalValue). It exists so callers that already hold a decoded object
// do not have to re-marshal and re-parse it.
func CanonicalizeValue(value any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, value); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func decodeCanonicalValue(raw []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := readCanonicalValue(decoder)
	if err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("canonical JSON contains trailing data")
		}
		return nil, fmt.Errorf("canonical JSON contains trailing data: %w", err)
	}
	return value, nil
}

func readCanonicalValue(decoder *json.Decoder) (any, error) {
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch value := token.(type) {
	case json.Delim:
		switch value {
		case '{':
			object := make(map[string]any)
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return nil, err
				}
				key, ok := keyToken.(string)
				if !ok {
					return nil, errors.New("canonical JSON object key is not a string")
				}
				if _, duplicate := object[key]; duplicate {
					return nil, fmt.Errorf("canonical JSON contains duplicate object key %q", key)
				}
				child, err := readCanonicalValue(decoder)
				if err != nil {
					return nil, err
				}
				object[key] = child
			}
			end, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim('}') {
				return nil, errors.New("canonical JSON object is not closed")
			}
			return object, nil
		case '[':
			array := make([]any, 0)
			for decoder.More() {
				child, err := readCanonicalValue(decoder)
				if err != nil {
					return nil, err
				}
				array = append(array, child)
			}
			end, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			if end != json.Delim(']') {
				return nil, errors.New("canonical JSON array is not closed")
			}
			return array, nil
		default:
			return nil, fmt.Errorf("unexpected canonical JSON delimiter %q", value)
		}
	case string, bool, nil, json.Number:
		return value, nil
	default:
		return nil, fmt.Errorf("unsupported canonical JSON value type %T", token)
	}
}

func writeCanonicalValue(buf *bytes.Buffer, value any) error {
	switch typed := value.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if typed {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		writeCanonicalString(buf, typed)
	case json.Number:
		number, err := canonicalNumber(typed.String())
		if err != nil {
			return err
		}
		buf.WriteString(number)
	case float64:
		number, err := canonicalNumber(strconv.FormatFloat(typed, 'g', -1, 64))
		if err != nil {
			return err
		}
		buf.WriteString(number)
	case float32:
		number, err := canonicalNumber(strconv.FormatFloat(float64(typed), 'g', -1, 32))
		if err != nil {
			return err
		}
		buf.WriteString(number)
	case int:
		buf.WriteString(strconv.FormatInt(int64(typed), 10))
	case int8:
		buf.WriteString(strconv.FormatInt(int64(typed), 10))
	case int16:
		buf.WriteString(strconv.FormatInt(int64(typed), 10))
	case int32:
		buf.WriteString(strconv.FormatInt(int64(typed), 10))
	case int64:
		buf.WriteString(strconv.FormatInt(typed, 10))
	case uint:
		buf.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint8:
		buf.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint16:
		buf.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint32:
		buf.WriteString(strconv.FormatUint(uint64(typed), 10))
	case uint64:
		buf.WriteString(strconv.FormatUint(typed, 10))
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(i, j int) bool { return lessUTF16(keys[i], keys[j]) })
		buf.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, key)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, typed[key]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case []any:
		buf.WriteByte('[')
		for i, child := range typed {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, child); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case []string:
		buf.WriteByte('[')
		for i, child := range typed {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, child)
		}
		buf.WriteByte(']')
	default:
		return fmt.Errorf("unsupported canonical JSON value type %T", value)
	}
	return nil
}

func writeCanonicalString(buf *bytes.Buffer, value string) {
	buf.WriteByte('"')
	for len(value) > 0 {
		r, size := utf8.DecodeRuneInString(value)
		value = value[size:]
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
				continue
			}
			buf.WriteRune(r)
		}
	}
	buf.WriteByte('"')
}

// canonicalNumber formats a number with the ECMAScript Number::toString rules
// required by RFC 8785. JSON input is already limited to finite decimal
// literals; NaN and Inf are rejected defensively.
func canonicalNumber(raw string) (string, error) {
	value, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return "", fmt.Errorf("canonical number %q: %w", raw, err)
	}
	if math.IsNaN(value) || math.IsInf(value, 0) {
		return "", fmt.Errorf("canonical number %q is not finite", raw)
	}
	if value == 0 {
		return "0", nil
	}

	negative := false
	scientific := strconv.FormatFloat(value, 'e', -1, 64)
	if strings.HasPrefix(scientific, "-") {
		negative = true
		scientific = strings.TrimPrefix(scientific, "-")
	}
	exponentIndex := strings.IndexByte(scientific, 'e')
	if exponentIndex < 0 {
		return "", fmt.Errorf("canonical number %q has no exponent", raw)
	}
	mantissa := scientific[:exponentIndex]
	exponent, err := strconv.Atoi(scientific[exponentIndex+1:])
	if err != nil {
		return "", fmt.Errorf("canonical number %q exponent: %w", raw, err)
	}
	digits := strings.Replace(mantissa, ".", "", 1)
	point := exponent + 1

	var out string
	switch {
	case point >= len(digits) && point <= 21:
		out = digits + strings.Repeat("0", point-len(digits))
	case point > 0 && point <= 21:
		out = digits[:point] + "." + digits[point:]
	case point > -6 && point <= 0:
		out = "0." + strings.Repeat("0", -point) + digits
	default:
		out = digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		exp := point - 1
		sign := "+"
		if exp < 0 {
			sign = "-"
			exp = -exp
		}
		out += "e" + sign + strconv.Itoa(exp)
	}
	if negative {
		out = "-" + out
	}
	return out, nil
}

func lessUTF16(left, right string) bool {
	leftUnits := utf16.Encode([]rune(left))
	rightUnits := utf16.Encode([]rune(right))
	for i := 0; i < len(leftUnits) && i < len(rightUnits); i++ {
		if leftUnits[i] != rightUnits[i] {
			return leftUnits[i] < rightUnits[i]
		}
	}
	return len(leftUnits) < len(rightUnits)
}
