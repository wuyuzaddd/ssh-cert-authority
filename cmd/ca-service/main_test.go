package main

import (
	"os"
	"strings"
	"testing"
)

// T165 A8: production ca-service must not silently override GOGC; the
// documented default is the standard Go runtime setting and operators may set
// GOGC explicitly, while only the load harness defaults to GOGC=400.
func TestT165ServiceDoesNotHideGOGC400Override(t *testing.T) {
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(source), "SetGCPercent") || strings.Contains(string(source), "GOGC") {
		t.Fatal("cmd/ca-service main.go must not override GOGC")
	}
	harness, err := os.ReadFile("../ca-loadtest/main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(harness), "SetGCPercent(400)") {
		t.Fatal("cmd/ca-loadtest should keep its harness-only GOGC=400 default")
	}
	docs, err := os.ReadFile("../../CA-SERVICE.md")
	if err != nil {
		t.Fatal(err)
	}
	docText := string(docs)
	for _, want := range []string{
		"GOGC",
		"GOGC=100",
		"GOGC=400",
		"heap/RSS",
		"cmd/ca-loadtest",
	} {
		if !strings.Contains(docText, want) {
			t.Fatalf("CA-SERVICE.md GOGC documentation is missing %q", want)
		}
	}
}
