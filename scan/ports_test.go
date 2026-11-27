package scan

import (
	"reflect"
	"testing"
)

func TestParsePorts(t *testing.T) {
	cases := []struct {
		in   string
		want []int
	}{
		{"80", []int{80}},
		{"80,443", []int{80, 443}},
		{"443,80,443", []int{80, 443}},
		{"20-23", []int{20, 21, 22, 23}},
		{"23-20", []int{20, 21, 22, 23}},
		{"22, 80 , 443", []int{22, 80, 443}},
		{"1-3,443", []int{1, 2, 3, 443}},
	}
	for _, c := range cases {
		got, err := ParsePorts(c.in)
		if err != nil {
			t.Fatalf("ParsePorts(%q) error: %v", c.in, err)
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("ParsePorts(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestParsePortsErrors(t *testing.T) {
	for _, in := range []string{"", "0", "70000", "abc", "80-abc", "-"} {
		if _, err := ParsePorts(in); err == nil {
			t.Errorf("ParsePorts(%q) expected error", in)
		}
	}
}

func TestTop100(t *testing.T) {
	if len(Top100) != 100 {
		t.Fatalf("Top100 has %d entries, want 100", len(Top100))
	}
	seen := map[int]bool{}
	for _, p := range Top100 {
		if p < 1 || p > 65535 {
			t.Errorf("port %d out of range", p)
		}
		if seen[p] {
			t.Errorf("duplicate port %d in Top100", p)
		}
		seen[p] = true
	}
}
