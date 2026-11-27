package scan

import (
	"reflect"
	"testing"
)

func TestExpandTargetsSingle(t *testing.T) {
	got, err := ExpandTargets("example.com, 10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com", "10.0.0.1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExpandTargetsCIDR(t *testing.T) {
	got, err := ExpandTargets("192.168.1.0/30")
	if err != nil {
		t.Fatal(err)
	}
	// /30 = .0-.3; network (.0) and broadcast (.3) dropped.
	want := []string{"192.168.1.1", "192.168.1.2"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExpandTargetsSlash31(t *testing.T) {
	got, err := ExpandTargets("192.168.1.0/31")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"192.168.1.0", "192.168.1.1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestExpandTargetsDedup(t *testing.T) {
	got, err := ExpandTargets("10.0.0.1,10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Errorf("expected dedup to 1, got %v", got)
	}
}

func TestExpandTargetsErrors(t *testing.T) {
	for _, in := range []string{"", "   ", "10.0.0.0/33", "fe80::/64"} {
		if _, err := ExpandTargets(in); err == nil {
			t.Errorf("ExpandTargets(%q) expected error", in)
		}
	}
}
