package recipe_test

import (
	"testing"

	recipe "github.com/bcyw/artex/spine/recipes"
)

func TestBoundedBody(t *testing.T) {
	tests := []struct {
		name          string
		limit         int
		parts         []string
		want          string
		wantTruncated bool
		wantDiscarded int64
	}{
		{name: "empty", limit: 5, parts: []string{}, want: ""},
		{name: "under limit", limit: 5, parts: []string{"abc"}, want: "abc"},
		{name: "at limit", limit: 5, parts: []string{"abcde"}, want: "abcde"},
		{name: "over limit", limit: 5, parts: []string{"abcdef"}, want: "abcde", wantTruncated: true, wantDiscarded: 1},
		{name: "multiple writes", limit: 5, parts: []string{"abc", "def"}, want: "abcde", wantTruncated: true, wantDiscarded: 1},
		{name: "after truncation", limit: 5, parts: []string{"abcdef", "gh"}, want: "abcde", wantTruncated: true, wantDiscarded: 3},
		{name: "zero limit", limit: 0, parts: []string{"abc"}, wantTruncated: true, wantDiscarded: 3},
		{name: "negative limit", limit: -1, parts: []string{"abc"}, wantTruncated: true, wantDiscarded: 3},
		{name: "multibyte truncation", limit: 1, parts: []string{"é"}, want: "\xc3", wantTruncated: true, wantDiscarded: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body := recipe.NewBoundedBody(tt.limit)
			for _, part := range tt.parts {
				body.Append([]byte(part))
			}
			if body.String() != tt.want || string(body.Bytes()) != tt.want {
				t.Fatalf("body = %q, bytes = %q, want %q", body.String(), body.Bytes(), tt.want)
			}
			if body.Len() != len(tt.want) {
				t.Fatalf("Len = %d, want %d", body.Len(), len(tt.want))
			}
			if body.Truncated() != tt.wantTruncated || body.Discarded() != tt.wantDiscarded {
				t.Fatalf("Truncated = %v, Discarded = %d", body.Truncated(), body.Discarded())
			}
			copyOfBytes := body.Bytes()
			if len(copyOfBytes) > 0 {
				copyOfBytes[0] = 'X'
				if body.String() != tt.want {
					t.Fatal("Bytes exposed internal storage")
				}
			}
		})
	}
}

func TestBoundedBodyZeroValue(t *testing.T) {
	var body recipe.BoundedBody
	if body.Append([]byte("data")) != 0 || !body.Truncated() || body.Discarded() != 4 {
		t.Fatalf("zero-value body = %#v", body)
	}
}

func TestObservation(t *testing.T) {
	observation := recipe.NewObservation()
	if observation.Headers == nil || observation.Signals == nil {
		t.Fatalf("NewObservation = %#v", observation)
	}
	observation.SetSignal("kind", "http")
	if observation.Signals["kind"] != "http" {
		t.Fatalf("Signals = %v", observation.Signals)
	}
	var zero recipe.Observation
	zero.SetSignal("kind", "http")
	if zero.Signals["kind"] != "http" {
		t.Fatalf("zero-value Signals = %v", zero.Signals)
	}
}
