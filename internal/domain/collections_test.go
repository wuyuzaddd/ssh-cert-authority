package domain

import (
	"slices"
	"testing"
)

func TestAppendUniquePreservesOrder(t *testing.T) {
	var got []string
	for _, value := range []string{"b", "a", "b", "c", "a"} {
		got = appendUnique(got, value)
	}
	want := []string{"b", "a", "c"}
	if !slices.Equal(got, want) {
		t.Fatalf("appendUnique = %v, want %v", got, want)
	}
}
