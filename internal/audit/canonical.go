package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
	"unsafe"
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
	return decodeCanonicalValueWithMode(raw, false)
}

func decodeCanonicalValueOwned(raw []byte) (any, error) {
	return decodeCanonicalValueWithMode(raw, true)
}

func decodeCanonicalValueWithMode(raw []byte, zeroCopy bool) (any, error) {
	parser := canonicalParser{data: raw, zeroCopy: zeroCopy}
	parser.skipWhitespace()
	if parser.pos >= len(parser.data) {
		return nil, errors.New("unexpected end of JSON input")
	}
	value, err := parser.parseValue()
	if err != nil {
		return nil, err
	}
	parser.skipWhitespace()
	if parser.pos != len(parser.data) {
		return nil, errors.New("canonical JSON contains trailing data")
	}
	return value, nil
}

const maxCanonicalJSONDepth = 10000

type canonicalParser struct {
	data     []byte
	pos      int
	depth    int
	zeroCopy bool
}

func (p *canonicalParser) skipWhitespace() {
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case ' ', '\t', '\n', '\r':
			p.pos++
		default:
			return
		}
	}
}

func (p *canonicalParser) parseValue() (any, error) {
	if p.pos >= len(p.data) {
		return nil, errors.New("unexpected end of JSON input")
	}
	switch p.data[p.pos] {
	case '{':
		return p.parseObject()
	case '[':
		return p.parseArray()
	case '"':
		return p.parseString()
	case 't':
		if p.consumeLiteral("true") {
			return true, nil
		}
		return nil, errors.New("invalid JSON literal")
	case 'f':
		if p.consumeLiteral("false") {
			return false, nil
		}
		return nil, errors.New("invalid JSON literal")
	case 'n':
		if p.consumeLiteral("null") {
			return nil, nil
		}
		return nil, errors.New("invalid JSON literal")
	default:
		if p.data[p.pos] == '-' || (p.data[p.pos] >= '0' && p.data[p.pos] <= '9') {
			return p.parseNumber()
		}
		return nil, fmt.Errorf("invalid JSON character %q", p.data[p.pos])
	}
}

func (p *canonicalParser) consumeLiteral(literal string) bool {
	if len(p.data)-p.pos < len(literal) || string(p.data[p.pos:p.pos+len(literal)]) != literal {
		return false
	}
	p.pos += len(literal)
	return true
}

func (p *canonicalParser) parseObject() (any, error) {
	p.depth++
	if p.depth > maxCanonicalJSONDepth {
		return nil, errors.New("canonical JSON exceeds maximum nesting depth")
	}
	defer func() { p.depth-- }()
	p.pos++ // {
	p.skipWhitespace()
	object := make(map[string]any, 16)
	if p.pos < len(p.data) && p.data[p.pos] == '}' {
		p.pos++
		return object, nil
	}
	for {
		p.skipWhitespace()
		if p.pos >= len(p.data) || p.data[p.pos] != '"' {
			return nil, errors.New("canonical JSON object key is not a string")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, duplicate := object[key]; duplicate {
			return nil, fmt.Errorf("canonical JSON contains duplicate object key %q", key)
		}
		p.skipWhitespace()
		if p.pos >= len(p.data) || p.data[p.pos] != ':' {
			return nil, errors.New("canonical JSON object is missing ':'")
		}
		p.pos++
		p.skipWhitespace()
		child, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		object[key] = child
		p.skipWhitespace()
		if p.pos >= len(p.data) {
			return nil, errors.New("canonical JSON object is not closed")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case '}':
			p.pos++
			return object, nil
		default:
			return nil, errors.New("canonical JSON object is not closed")
		}
	}
}

func (p *canonicalParser) parseArray() (any, error) {
	p.depth++
	if p.depth > maxCanonicalJSONDepth {
		return nil, errors.New("canonical JSON exceeds maximum nesting depth")
	}
	defer func() { p.depth-- }()
	p.pos++ // [
	p.skipWhitespace()
	array := make([]any, 0, 8)
	if p.pos < len(p.data) && p.data[p.pos] == ']' {
		p.pos++
		return array, nil
	}
	for {
		p.skipWhitespace()
		child, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		array = append(array, child)
		p.skipWhitespace()
		if p.pos >= len(p.data) {
			return nil, errors.New("canonical JSON array is not closed")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			continue
		case ']':
			p.pos++
			return array, nil
		default:
			return nil, errors.New("canonical JSON array is not closed")
		}
	}
}

func (p *canonicalParser) parseString() (string, error) {
	if p.pos >= len(p.data) || p.data[p.pos] != '"' {
		return "", errors.New("expected JSON string")
	}
	p.pos++
	start := p.pos
	hasNonASCII := false
	// Fast path: no escape or control characters and valid UTF-8.
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		if c == '"' {
			raw := p.data[start:p.pos]
			p.pos++
			if !hasNonASCII || utf8.Valid(raw) {
				if p.zeroCopy && len(raw) > 0 {
					return unsafe.String(unsafe.SliceData(raw), len(raw)), nil
				}
				return string(raw), nil
			}
			return string(replaceInvalidUTF8(raw)), nil
		}
		if c == '\\' || c < 0x20 {
			break
		}
		if c >= 0x80 {
			// Validate the rest only at the closing quote; keep scanning.
			hasNonASCII = true
			p.pos++
			continue
		}
		p.pos++
	}
	if p.pos >= len(p.data) {
		return "", errors.New("unterminated JSON string")
	}
	if p.data[p.pos] < 0x20 {
		return "", errors.New("invalid control character in JSON string")
	}
	// Escaped or invalid-UTF-8 string: decode incrementally into a buffer.
	out := make([]byte, 0, p.pos-start+16)
	out = append(out, replaceInvalidUTF8(p.data[start:p.pos])...)
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		switch {
		case c == '"':
			p.pos++
			return string(out), nil
		case c < 0x20:
			return "", errors.New("invalid control character in JSON string")
		case c == '\\':
			p.pos++
			if p.pos >= len(p.data) {
				return "", errors.New("unterminated JSON escape")
			}
			esc := p.data[p.pos]
			p.pos++
			switch esc {
			case '"', '\\', '/':
				out = append(out, esc)
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'u':
				r, err := p.parseUnicodeEscape()
				if err != nil {
					return "", err
				}
				out = utf8.AppendRune(out, r)
			default:
				return "", fmt.Errorf("invalid JSON escape \\%c", esc)
			}
		case c < 0x80:
			out = append(out, c)
			p.pos++
		default:
			r, size := utf8.DecodeRune(p.data[p.pos:])
			if r == utf8.RuneError && size == 1 {
				out = utf8.AppendRune(out, utf8.RuneError)
			} else {
				out = append(out, p.data[p.pos:p.pos+size]...)
			}
			p.pos += size
		}
	}
	return "", errors.New("unterminated JSON string")
}

func (p *canonicalParser) parseUnicodeEscape() (rune, error) {
	hex := func() (uint32, error) {
		if p.pos+4 > len(p.data) {
			return 0, errors.New("incomplete Unicode escape")
		}
		var value uint32
		for i := 0; i < 4; i++ {
			ch := p.data[p.pos+i]
			value <<= 4
			switch {
			case ch >= '0' && ch <= '9':
				value |= uint32(ch - '0')
			case ch >= 'a' && ch <= 'f':
				value |= uint32(ch-'a') + 10
			case ch >= 'A' && ch <= 'F':
				value |= uint32(ch-'A') + 10
			default:
				return 0, errors.New("invalid Unicode escape")
			}
		}
		p.pos += 4
		return value, nil
	}
	first, err := hex()
	if err != nil {
		return 0, err
	}
	if first >= 0xD800 && first <= 0xDBFF {
		if p.pos+2 <= len(p.data) && p.data[p.pos] == '\\' && p.data[p.pos+1] == 'u' {
			saved := p.pos
			p.pos += 2
			second, err := hex()
			if err != nil {
				p.pos = saved
				return utf8.RuneError, nil
			}
			if second >= 0xDC00 && second <= 0xDFFF {
				return rune(0x10000 + (first-0xD800)<<10 + (second - 0xDC00)), nil
			}
			p.pos = saved
			return utf8.RuneError, nil
		}
		return utf8.RuneError, nil
	}
	if first >= 0xDC00 && first <= 0xDFFF {
		return utf8.RuneError, nil
	}
	return rune(first), nil
}

func replaceInvalidUTF8(raw []byte) []byte {
	out := make([]byte, 0, len(raw))
	for len(raw) > 0 {
		r, size := utf8.DecodeRune(raw)
		if r == utf8.RuneError && size == 1 {
			out = utf8.AppendRune(out, utf8.RuneError)
			raw = raw[1:]
			continue
		}
		out = append(out, raw[:size]...)
		raw = raw[size:]
	}
	return out
}

func (p *canonicalParser) parseNumber() (any, error) {
	start := p.pos
	if p.pos < len(p.data) && p.data[p.pos] == '-' {
		p.pos++
	}
	if p.pos >= len(p.data) {
		return nil, errors.New("invalid JSON number")
	}
	if p.data[p.pos] == '0' {
		p.pos++
		if p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			return nil, errors.New("invalid JSON number with leading zero")
		}
	} else if p.data[p.pos] >= '1' && p.data[p.pos] <= '9' {
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
	} else {
		return nil, errors.New("invalid JSON number")
	}
	if p.pos < len(p.data) && p.data[p.pos] == '.' {
		p.pos++
		digits := p.pos
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == digits {
			return nil, errors.New("invalid JSON number fraction")
		}
	}
	if p.pos < len(p.data) && (p.data[p.pos] == 'e' || p.data[p.pos] == 'E') {
		p.pos++
		if p.pos < len(p.data) && (p.data[p.pos] == '+' || p.data[p.pos] == '-') {
			p.pos++
		}
		digits := p.pos
		for p.pos < len(p.data) && p.data[p.pos] >= '0' && p.data[p.pos] <= '9' {
			p.pos++
		}
		if p.pos == digits {
			return nil, errors.New("invalid JSON number exponent")
		}
	}
	return json.Number(string(p.data[start:p.pos])), nil
}

// canonicalizeMapWithSortedKeys writes an object using a precomputed RFC 8785
// key order. If the object carries a key outside the supplied order it falls
// back to the generic sort path so unknown keys can never be silently dropped.
func canonicalizeMapWithSortedKeys(object map[string]any, sortedKeys []string) ([]byte, error) {
	buf := make([]byte, 0, len(object)*32+16)
	buf = append(buf, '{')
	written := 0
	for _, key := range sortedKeys {
		value, ok := object[key]
		if !ok {
			continue
		}
		if written > 0 {
			buf = append(buf, ',')
		}
		buf = appendCanonicalString(buf, key)
		buf = append(buf, ':')
		var err error
		buf, err = appendCanonicalValue(buf, value)
		if err != nil {
			return nil, err
		}
		written++
	}
	if written != len(object) {
		return CanonicalizeValue(object)
	}
	buf = append(buf, '}')
	return buf, nil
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
		slices.SortFunc(keys, compareUTF16)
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
	start := 0
	for i := 0; i < len(value); {
		c := value[i]
		if c >= 0x20 && c < 0x80 && c != '"' && c != '\\' {
			i++
			continue
		}
		if c < 0x80 {
			if start < i {
				buf.WriteString(value[start:i])
			}
			switch c {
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
				const hexDigits = "0123456789abcdef"
				buf.WriteString(`\u00`)
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0x0f])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && size == 1 {
			// Match the previous rune-by-rune writer: invalid UTF-8 bytes are
			// replaced with U+FFFD instead of being copied verbatim.
			if start < i {
				buf.WriteString(value[start:i])
			}
			buf.WriteRune(utf8.RuneError)
			i++
			start = i
			continue
		}
		i += size
	}
	if start < len(value) {
		buf.WriteString(value[start:])
	}
	buf.WriteByte('"')
}

func appendCanonicalString(dst []byte, value string) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(value); {
		c := value[i]
		if c >= 0x20 && c < 0x80 && c != '"' && c != '\\' {
			i++
			continue
		}
		if c < 0x80 {
			if start < i {
				dst = append(dst, value[start:i]...)
			}
			switch c {
			case '"':
				dst = append(dst, `\"`...)
			case '\\':
				dst = append(dst, `\\`...)
			case '\b':
				dst = append(dst, `\b`...)
			case '\f':
				dst = append(dst, `\f`...)
			case '\n':
				dst = append(dst, `\n`...)
			case '\r':
				dst = append(dst, `\r`...)
			case '\t':
				dst = append(dst, `\t`...)
			default:
				const hexDigits = "0123456789abcdef"
				dst = append(dst, `\u00`...)
				dst = append(dst, hexDigits[c>>4], hexDigits[c&0x0f])
			}
			i++
			start = i
			continue
		}
		r, size := utf8.DecodeRuneInString(value[i:])
		if r == utf8.RuneError && size == 1 {
			if start < i {
				dst = append(dst, value[start:i]...)
			}
			dst = utf8.AppendRune(dst, utf8.RuneError)
			i++
			start = i
			continue
		}
		i += size
	}
	if start < len(value) {
		dst = append(dst, value[start:]...)
	}
	return append(dst, '"')
}

func appendCanonicalValue(dst []byte, value any) ([]byte, error) {
	switch typed := value.(type) {
	case nil:
		return append(dst, "null"...), nil
	case bool:
		if typed {
			return append(dst, "true"...), nil
		}
		return append(dst, "false"...), nil
	case string:
		return appendCanonicalString(dst, typed), nil
	case json.Number:
		number, err := canonicalNumber(typed.String())
		if err != nil {
			return nil, err
		}
		return append(dst, number...), nil
	case float64:
		number, err := canonicalNumber(strconv.FormatFloat(typed, 'g', -1, 64))
		if err != nil {
			return nil, err
		}
		return append(dst, number...), nil
	case float32:
		number, err := canonicalNumber(strconv.FormatFloat(float64(typed), 'g', -1, 32))
		if err != nil {
			return nil, err
		}
		return append(dst, number...), nil
	case int:
		return strconv.AppendInt(dst, int64(typed), 10), nil
	case int8:
		return strconv.AppendInt(dst, int64(typed), 10), nil
	case int16:
		return strconv.AppendInt(dst, int64(typed), 10), nil
	case int32:
		return strconv.AppendInt(dst, int64(typed), 10), nil
	case int64:
		return strconv.AppendInt(dst, typed, 10), nil
	case uint:
		return strconv.AppendUint(dst, uint64(typed), 10), nil
	case uint8:
		return strconv.AppendUint(dst, uint64(typed), 10), nil
	case uint16:
		return strconv.AppendUint(dst, uint64(typed), 10), nil
	case uint32:
		return strconv.AppendUint(dst, uint64(typed), 10), nil
	case uint64:
		return strconv.AppendUint(dst, typed, 10), nil
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		slices.SortFunc(keys, compareUTF16)
		dst = append(dst, '{')
		for i, key := range keys {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendCanonicalString(dst, key)
			dst = append(dst, ':')
			var err error
			dst, err = appendCanonicalValue(dst, typed[key])
			if err != nil {
				return nil, err
			}
		}
		return append(dst, '}'), nil
	case []any:
		dst = append(dst, '[')
		for i, child := range typed {
			if i > 0 {
				dst = append(dst, ',')
			}
			var err error
			dst, err = appendCanonicalValue(dst, child)
			if err != nil {
				return nil, err
			}
		}
		return append(dst, ']'), nil
	case []string:
		dst = append(dst, '[')
		for i, child := range typed {
			if i > 0 {
				dst = append(dst, ',')
			}
			dst = appendCanonicalString(dst, child)
		}
		return append(dst, ']'), nil
	default:
		return nil, fmt.Errorf("unsupported canonical JSON value type %T", value)
	}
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

func compareUTF16(left, right string) int {
	if isASCII(left) && isASCII(right) {
		return strings.Compare(left, right)
	}
	leftUnits := utf16.Encode([]rune(left))
	rightUnits := utf16.Encode([]rune(right))
	for i := 0; i < len(leftUnits) && i < len(rightUnits); i++ {
		if leftUnits[i] != rightUnits[i] {
			if leftUnits[i] < rightUnits[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(leftUnits) < len(rightUnits):
		return -1
	case len(leftUnits) > len(rightUnits):
		return 1
	default:
		return 0
	}
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] >= 0x80 {
			return false
		}
	}
	return true
}
