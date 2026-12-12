package domain

import (
	"slices"
	"testing"
)

func TestAppendUniquePreservesOrder(t *testing.T) {
	var got []string
	for _, value := range []string{"b", "a", "b", "c", "a"} {
		got = AppendUnique(got, value)
	}
	want := []string{"b", "a", "c"}
	if !slices.Equal(got, want) {
		t.Fatalf("AppendUnique = %v, want %v", got, want)
	}
}

func TestAppendUniqueAcceptsNilValues(t *testing.T) {
	got := AppendUnique(nil, "only")
	if !slices.Equal(got, []string{"only"}) {
		t.Fatalf("AppendUnique(nil, \"only\") = %v, want [only]", got)
	}
}

func TestAppendUniqueDoesNotRepeatExistingValue(t *testing.T) {
	got := AppendUnique([]string{"first", "second"}, "first")
	if !slices.Equal(got, []string{"first", "second"}) {
		t.Fatalf("AppendUnique = %v, want [first second]", got)
	}
}
