package labelvalue

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		in     string
		want   string
		wantOK bool
	}{
		{"finance", "finance", true},
		{"Finance", "finance", true},
		{"  PROJECT-1234  ", "project-1234", true},
		{"Research & Development", "research-development", true},
		{"a..b__c", "a..b__c", true},
		{"--edge--", "edge", true},
		{"日本", "", false},
		{"", "", false},
		{"!!!", "", false},
		{strings.Repeat("a", 70), strings.Repeat("a", 63), true},
		{strings.Repeat("a", 62) + "-b", strings.Repeat("a", 62), true}, // truncation leaves a trailing dash, which is trimmed
	}
	for _, c := range cases {
		got, ok := Normalize(c.in)
		if got != c.want || ok != c.wantOK {
			t.Errorf("Normalize(%q) = (%q, %v), want (%q, %v)", c.in, got, ok, c.want, c.wantOK)
		}
	}
}
