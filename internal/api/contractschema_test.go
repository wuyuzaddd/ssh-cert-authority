package api

// Contract test support: load the real OpenAPI document and JSON Schemas from
// the frozen contract repository and validate instances against them.
//
// The CA module already depends on the contract repository through the
// `../sshCA-center` module replacement, so CI always has the files available.
// Set SSHCA_CONTRACT_DIR to point at a different checkout.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type contractDocs struct {
	root        string
	openAPIPath string
	openAPI     map[string]any
	schemas     map[string]map[string]any
}

func contractRoot(t *testing.T) string {
	t.Helper()

	var candidates []string
	if dir := os.Getenv("SSHCA_CONTRACT_DIR"); dir != "" {
		candidates = append(candidates, dir)
	}
	if _, file, _, ok := runtime.Caller(0); ok {
		dir := filepath.Dir(file)
		for {
			if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				candidates = append(candidates, filepath.Join(dir, "..", "sshCA-center"))
				break
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	candidates = append(candidates, "/workspace/sshCA-center")

	for _, candidate := range candidates {
		root, err := filepath.Abs(candidate)
		if err != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(root, "api", "openapi.yaml")); err == nil {
			if _, err := os.Stat(filepath.Join(root, "schemas", "problem.schema.json")); err == nil {
				return root
			}
		}
	}
	t.Fatalf("contract repository not found; looked in %v (set SSHCA_CONTRACT_DIR)", candidates)
	return ""
}

func loadContractDocs(t *testing.T) *contractDocs {
	t.Helper()

	root := contractRoot(t)
	openAPIPath := filepath.Join(root, "api", "openapi.yaml")
	raw, err := os.ReadFile(openAPIPath)
	if err != nil {
		t.Fatalf("read OpenAPI: %v", err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse OpenAPI: %v", err)
	}
	info, ok := doc["info"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI document has no info object")
	}
	if version, _ := info["version"].(string); version == "" {
		t.Fatal("OpenAPI info.version is empty")
	}
	if paths, ok := doc["paths"].(map[string]any); !ok || len(paths) == 0 {
		t.Fatal("OpenAPI document has no paths")
	}
	if _, ok := doc["components"].(map[string]any); !ok {
		t.Fatal("OpenAPI document has no components")
	}
	docs := &contractDocs{
		root:        root,
		openAPIPath: openAPIPath,
		openAPI:     doc,
		schemas:     make(map[string]map[string]any),
	}
	problemSchema := docs.schemaFile(t, filepath.Join(root, "schemas", "problem.schema.json"))
	properties, _ := problemSchema["properties"].(map[string]any)
	codeSchema, _ := properties["code"].(map[string]any)
	codes, _ := codeSchema["enum"].([]any)
	for _, raw := range codes {
		if code, ok := raw.(string); ok {
			contractProblemCodes[code] = true
		}
	}
	if len(contractProblemCodes) == 0 {
		t.Fatal("problem.schema.json declares no error code enum")
	}
	return docs
}

func (d *contractDocs) schemaFile(t *testing.T, path string) map[string]any {
	t.Helper()

	path = filepath.Clean(path)
	if cached, ok := d.schemas[path]; ok {
		return cached
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read schema %s: %v", path, err)
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse schema %s: %v", path, err)
	}
	d.schemas[path] = doc
	return doc
}

func splitRef(ref string) (string, string) {
	if idx := strings.IndexByte(ref, '#'); idx >= 0 {
		return ref[:idx], ref[idx+1:]
	}
	return ref, ""
}

// resolveRef resolves a JSON Schema $ref relative to baseFile. baseFile may be
// the OpenAPI document for local component references.
func (d *contractDocs) resolveRef(t *testing.T, baseFile, ref string) (any, string) {
	t.Helper()

	filePart, pointer := splitRef(ref)
	target := baseFile
	if filePart != "" {
		if filepath.IsAbs(filePart) {
			target = filePart
		} else {
			target = filepath.Join(filepath.Dir(baseFile), filePart)
		}
	}
	target = filepath.Clean(target)

	var root any
	if target == d.openAPIPath {
		root = d.openAPI
	} else {
		root = d.schemaFile(t, target)
	}
	node, err := jsonPointer(root, pointer)
	if err != nil {
		t.Fatalf("resolve $ref %q from %s: %v", ref, baseFile, err)
	}
	return node, target
}

func jsonPointer(root any, pointer string) (any, error) {
	if pointer == "" {
		return root, nil
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, fmt.Errorf("JSON pointer %q does not start with /", pointer)
	}
	node := root
	for _, token := range strings.Split(pointer[1:], "/") {
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch current := node.(type) {
		case map[string]any:
			next, ok := current[token]
			if !ok {
				return nil, fmt.Errorf("missing object key %q", token)
			}
			node = next
		case []any:
			var index int
			if _, err := fmt.Sscanf(token, "%d", &index); err != nil || index < 0 || index >= len(current) {
				return nil, fmt.Errorf("invalid array index %q", token)
			}
			node = current[index]
		default:
			return nil, fmt.Errorf("cannot descend into %T with token %q", node, token)
		}
	}
	return node, nil
}

func decodeJSONValue(t *testing.T, raw []byte) any {
	t.Helper()

	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatalf("decode JSON instance: %v (%s)", err, raw)
	}
	return value
}

// validateRef validates instance against the schema referenced by ref.
func (d *contractDocs) validateRef(t *testing.T, baseFile, ref string, instance any) []string {
	t.Helper()

	node, target := d.resolveRef(t, baseFile, ref)
	var failures []string
	d.validateNode(t, node, target, instance, "$", 0, &failures)
	return failures
}

func (d *contractDocs) validateNode(t *testing.T, schema any, baseFile string, instance any, path string, depth int, failures *[]string) {
	t.Helper()

	if depth > 128 {
		*failures = append(*failures, path+": schema recursion is too deep")
		return
	}
	if allowed, ok := schema.(bool); ok {
		if !allowed {
			*failures = append(*failures, path+": schema is false")
		}
		return
	}
	object, ok := schema.(map[string]any)
	if !ok {
		*failures = append(*failures, fmt.Sprintf("%s: invalid schema node %T", path, schema))
		return
	}

	if ref, ok := object["$ref"].(string); ok {
		refSchema, refBase := d.resolveRef(t, baseFile, ref)
		d.validateNode(t, refSchema, refBase, instance, path, depth+1, failures)
	}

	if rawType, ok := object["type"]; ok {
		if types, ok := rawType.([]any); ok {
			matched := false
			for _, candidate := range types {
				if name, ok := candidate.(string); ok && matchesJSONType(instance, name) {
					matched = true
					break
				}
			}
			if !matched {
				*failures = append(*failures, fmt.Sprintf("%s: type %T does not match any of %v", path, instance, types))
			}
		} else if name, ok := rawType.(string); ok && !matchesJSONType(instance, name) {
			*failures = append(*failures, fmt.Sprintf("%s: type %T does not match %s", path, instance, name))
		}
	}

	if constant, ok := object["const"]; ok && !jsonValueEqual(instance, constant) {
		*failures = append(*failures, fmt.Sprintf("%s: value %v does not equal const %v", path, instance, constant))
	}
	if values, ok := object["enum"].([]any); ok {
		matched := false
		for _, candidate := range values {
			if jsonValueEqual(instance, candidate) {
				matched = true
				break
			}
		}
		if !matched {
			*failures = append(*failures, fmt.Sprintf("%s: value %v is not one of %v", path, instance, values))
		}
	}

	if all, ok := object["allOf"].([]any); ok {
		for _, sub := range all {
			d.validateNode(t, sub, baseFile, instance, path, depth+1, failures)
		}
	}
	if any, ok := object["anyOf"].([]any); ok {
		matched := false
		for _, sub := range any {
			var candidate []string
			d.validateNode(t, sub, baseFile, instance, path, depth+1, &candidate)
			if len(candidate) == 0 {
				matched = true
				break
			}
		}
		if !matched {
			*failures = append(*failures, fmt.Sprintf("%s: value %v does not match anyOf", path, instance))
		}
	}
	if negated, ok := object["not"]; ok {
		var candidate []string
		d.validateNode(t, negated, baseFile, instance, path, depth+1, &candidate)
		if len(candidate) == 0 {
			*failures = append(*failures, path+": value matches a forbidden schema")
		}
	}
	if condition, ok := object["if"]; ok {
		var candidate []string
		d.validateNode(t, condition, baseFile, instance, path, depth+1, &candidate)
		branch := object["else"]
		if len(candidate) == 0 {
			branch = object["then"]
		}
		if branch != nil {
			d.validateNode(t, branch, baseFile, instance, path, depth+1, failures)
		}
	}

	d.validateScalar(t, object, instance, path, failures)
	d.validateObject(t, object, baseFile, instance, path, depth, failures)
	d.validateArray(t, object, baseFile, instance, path, depth, failures)
}

func (d *contractDocs) validateScalar(t *testing.T, schema map[string]any, instance any, path string, failures *[]string) {
	t.Helper()

	if text, ok := instance.(string); ok {
		if minimum, ok := numberValue(schema["minLength"]); ok && len([]rune(text)) < int(minimum) {
			*failures = append(*failures, fmt.Sprintf("%s: string length %d is below minLength %v", path, len([]rune(text)), minimum))
		}
		if maximum, ok := numberValue(schema["maxLength"]); ok && len([]rune(text)) > int(maximum) {
			*failures = append(*failures, fmt.Sprintf("%s: string length %d exceeds maxLength %v", path, len([]rune(text)), maximum))
		}
		if pattern, ok := schema["pattern"].(string); ok {
			matcher, err := regexp.Compile(pattern)
			if err != nil {
				*failures = append(*failures, fmt.Sprintf("%s: invalid schema pattern %q: %v", path, pattern, err))
			} else if !matcher.MatchString(text) {
				*failures = append(*failures, fmt.Sprintf("%s: %q does not match pattern %q", path, text, pattern))
			}
		}
		if format, ok := schema["format"].(string); ok {
			if err := validateFormat(format, text); err != nil {
				*failures = append(*failures, fmt.Sprintf("%s: %q is not a valid %s: %v", path, text, format, err))
			}
		}
		if encoding, ok := schema["contentEncoding"].(string); ok && encoding == "base64" {
			if _, err := base64.StdEncoding.DecodeString(text); err != nil {
				if _, rawErr := base64.RawStdEncoding.DecodeString(text); rawErr != nil {
					*failures = append(*failures, fmt.Sprintf("%s: %q is not valid base64", path, text))
				}
			}
		}
	}

	if value, ok := numberValue(instance); ok {
		if minimum, ok := numberValue(schema["minimum"]); ok && value < minimum {
			*failures = append(*failures, fmt.Sprintf("%s: %v is below minimum %v", path, value, minimum))
		}
		if maximum, ok := numberValue(schema["maximum"]); ok && value > maximum {
			*failures = append(*failures, fmt.Sprintf("%s: %v exceeds maximum %v", path, value, maximum))
		}
	}
}

func (d *contractDocs) validateObject(t *testing.T, schema map[string]any, baseFile string, instance any, path string, depth int, failures *[]string) {
	t.Helper()

	object, ok := instance.(map[string]any)
	if !ok {
		return
	}
	if required, ok := schema["required"].([]any); ok {
		for _, raw := range required {
			field, ok := raw.(string)
			if !ok {
				continue
			}
			if _, present := object[field]; !present {
				*failures = append(*failures, fmt.Sprintf("%s: missing required field %q", path, field))
			}
		}
	}
	properties, _ := schema["properties"].(map[string]any)
	additional, hasAdditional := schema["additionalProperties"]
	for field, value := range object {
		if child, ok := properties[field]; ok {
			d.validateNode(t, child, baseFile, value, path+"."+field, depth+1, failures)
			continue
		}
		if !hasAdditional {
			continue
		}
		switch rule := additional.(type) {
		case bool:
			if !rule {
				*failures = append(*failures, fmt.Sprintf("%s: additional property %q is not allowed", path, field))
			}
		case map[string]any:
			d.validateNode(t, rule, baseFile, value, path+"."+field, depth+1, failures)
		}
	}
}

func (d *contractDocs) validateArray(t *testing.T, schema map[string]any, baseFile string, instance any, path string, depth int, failures *[]string) {
	t.Helper()

	items, ok := instance.([]any)
	if !ok {
		return
	}
	if minimum, ok := numberValue(schema["minItems"]); ok && len(items) < int(minimum) {
		*failures = append(*failures, fmt.Sprintf("%s: %d items is below minItems %v", path, len(items), minimum))
	}
	if maximum, ok := numberValue(schema["maxItems"]); ok && len(items) > int(maximum) {
		*failures = append(*failures, fmt.Sprintf("%s: %d items exceeds maxItems %v", path, len(items), maximum))
	}
	if unique, ok := schema["uniqueItems"].(bool); ok && unique {
		seen := make(map[string]bool, len(items))
		for index, item := range items {
			encoded, _ := json.Marshal(item)
			if seen[string(encoded)] {
				*failures = append(*failures, fmt.Sprintf("%s[%d]: duplicate array item", path, index))
			}
			seen[string(encoded)] = true
		}
	}
	if itemSchema, ok := schema["items"]; ok {
		for index, item := range items {
			d.validateNode(t, itemSchema, baseFile, item, fmt.Sprintf("%s[%d]", path, index), depth+1, failures)
		}
	}
	if containsSchema, ok := schema["contains"]; ok {
		matches := 0
		for _, item := range items {
			var candidate []string
			d.validateNode(t, containsSchema, baseFile, item, path, depth+1, &candidate)
			if len(candidate) == 0 {
				matches++
			}
		}
		minimum := 1
		if value, ok := numberValue(schema["minContains"]); ok {
			minimum = int(value)
		}
		if matches < minimum {
			*failures = append(*failures, fmt.Sprintf("%s: contains matched %d items, want at least %d", path, matches, minimum))
		}
	}
}

func matchesJSONType(instance any, name string) bool {
	switch name {
	case "null":
		return instance == nil
	case "object":
		_, ok := instance.(map[string]any)
		return ok
	case "array":
		_, ok := instance.([]any)
		return ok
	case "string":
		_, ok := instance.(string)
		return ok
	case "boolean":
		_, ok := instance.(bool)
		return ok
	case "number":
		_, ok := numberValue(instance)
		return ok
	case "integer":
		value, ok := numberValue(instance)
		return ok && value == math.Trunc(value)
	default:
		return false
	}
}

func numberValue(value any) (float64, bool) {
	switch number := value.(type) {
	case json.Number:
		parsed, err := number.Float64()
		return parsed, err == nil
	case float64:
		return number, true
	case float32:
		return float64(number), true
	case int:
		return float64(number), true
	case int64:
		return float64(number), true
	case int32:
		return float64(number), true
	default:
		return 0, false
	}
}

func jsonValueEqual(left, right any) bool {
	leftJSON, leftErr := json.Marshal(left)
	rightJSON, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftJSON, rightJSON)
}

func validateFormat(format, value string) error {
	switch format {
	case "date-time":
		_, err := time.Parse(time.RFC3339Nano, value)
		return err
	case "ipv4":
		if parsed := net.ParseIP(value); parsed == nil || parsed.To4() == nil {
			return fmt.Errorf("not an IPv4 address")
		}
		return nil
	case "ipv6":
		parsed := net.ParseIP(value)
		if parsed == nil || parsed.To4() != nil {
			return fmt.Errorf("not an IPv6 address")
		}
		return nil
	case "uri", "uri-reference":
		if strings.ContainsAny(value, " \t\r\n") {
			return fmt.Errorf("contains whitespace")
		}
		_, err := url.Parse(value)
		return err
	default:
		// Formats are annotations in JSON Schema; unknown formats do not fail.
		return nil
	}
}

// openAPIOperations lists every method/path pair in the contract.
type openAPIOperation struct {
	Method string
	Path   string
}

func (d *contractDocs) operations() []openAPIOperation {
	paths, _ := d.openAPI["paths"].(map[string]any)
	var operations []openAPIOperation
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			continue
		}
		for method := range item {
			switch strings.ToLower(method) {
			case "get", "post", "put", "patch", "delete":
				operations = append(operations, openAPIOperation{Method: strings.ToUpper(method), Path: path})
			}
		}
	}
	sort.Slice(operations, func(i, j int) bool {
		if operations[i].Path == operations[j].Path {
			return operations[i].Method < operations[j].Method
		}
		return operations[i].Path < operations[j].Path
	})
	return operations
}

func (d *contractDocs) operation(t *testing.T, method, path string) map[string]any {
	t.Helper()

	paths, ok := d.openAPI["paths"].(map[string]any)
	if !ok {
		t.Fatal("OpenAPI paths is not an object")
	}
	item, ok := paths[path].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI path %q is not declared", path)
	}
	op, ok := item[strings.ToLower(method)].(map[string]any)
	if !ok {
		t.Fatalf("OpenAPI operation %s %s is not declared", method, path)
	}
	return op
}

func (d *contractDocs) derefOpenAPI(t *testing.T, node any) any {
	t.Helper()

	for {
		object, ok := node.(map[string]any)
		if !ok {
			return node
		}
		ref, ok := object["$ref"].(string)
		if !ok {
			return node
		}
		node, _ = d.resolveRef(t, d.openAPIPath, ref)
	}
}

func schemaRefFromContent(t *testing.T, content any) (string, bool) {
	t.Helper()

	media, ok := content.(map[string]any)
	if !ok {
		return "", false
	}
	for _, contentType := range []string{"application/json", "application/problem+json"} {
		entry, ok := media[contentType].(map[string]any)
		if !ok {
			continue
		}
		schema, ok := entry["schema"].(map[string]any)
		if !ok {
			continue
		}
		if ref, ok := schema["$ref"].(string); ok {
			return ref, true
		}
	}
	return "", false
}

// requestSchemaRef returns the request body schema $ref for an operation.
func (d *contractDocs) requestSchemaRef(t *testing.T, method, path string) (string, bool) {
	t.Helper()

	op := d.operation(t, method, path)
	body, ok := op["requestBody"].(map[string]any)
	if !ok {
		return "", false
	}
	content, ok := body["content"]
	if !ok {
		return "", false
	}
	return schemaRefFromContent(t, content)
}

// responseSchemaRef returns the JSON response schema $ref for one status code.
func (d *contractDocs) responseSchemaRef(t *testing.T, method, path, status string) (string, bool) {
	t.Helper()

	op := d.operation(t, method, path)
	responses, ok := op["responses"].(map[string]any)
	if !ok {
		return "", false
	}
	response, ok := responses[status]
	if !ok {
		return "", false
	}
	response = d.derefOpenAPI(t, response)
	object, ok := response.(map[string]any)
	if !ok {
		return "", false
	}
	content, ok := object["content"]
	if !ok {
		return "", false
	}
	return schemaRefFromContent(t, content)
}

func (d *contractDocs) responseDeclared(t *testing.T, method, path, status string) bool {
	t.Helper()

	op := d.operation(t, method, path)
	responses, ok := op["responses"].(map[string]any)
	if !ok {
		return false
	}
	_, ok = responses[status]
	return ok
}
