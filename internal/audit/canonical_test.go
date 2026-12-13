package audit_test

import (
	"testing"

	"github.com/cloudtools/ssh-cert-authority/internal/audit"
)

func TestCanonicalJSONRFC8785Shapes(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{name: "sorted keys no whitespace", in: `{ "b" : 1, "a" : "x" }`, want: `{"a":"x","b":1}`},
		{name: "no html escaping", in: `{"a":"<&>"}`, want: `{"a":"<&>"}`},
		{name: "control escaping", in: `{"a":"\u0001\n\t"}`, want: `{"a":"\u0001\n\t"}`},
		{name: "integer", in: `{"n":1.0}`, want: `{"n":1}`},
		{name: "negative zero", in: `{"n":-0}`, want: `{"n":0}`},
		{name: "small fixed", in: `{"n":0.000001}`, want: `{"n":0.000001}`},
		{name: "small exponent", in: `{"n":0.0000001}`, want: `{"n":1e-7}`},
		{name: "large fixed", in: `{"n":1e20}`, want: `{"n":100000000000000000000}`},
		{name: "large exponent", in: `{"n":1e21}`, want: `{"n":1e+21}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := audit.CanonicalJSON([]byte(tc.in))
			if err != nil {
				t.Fatalf("CanonicalJSON: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("CanonicalJSON = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestCanonicalJSONRejectsDuplicateAndTrailing(t *testing.T) {
	for _, raw := range []string{
		`{"a":1,"a":2}`,
		`{"a":1}{"b":2}`,
	} {
		if _, err := audit.CanonicalJSON([]byte(raw)); err == nil {
			t.Fatalf("CanonicalJSON accepted %s", raw)
		}
	}
}
