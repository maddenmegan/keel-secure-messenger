package main

import (
	"testing"
)

func TestAccountAnchorListenAddressMustBeNumericLoopback(t *testing.T) {
	for _, address := range []string{"127.0.0.1:8444", "[::1]:8444"} {
		if !isLoopbackListenAddress(address) {
			t.Fatalf("loopback address rejected: %s", address)
		}
	}
	for _, address := range []string{"localhost:8444", "0.0.0.0:8444", ":8444", "192.0.2.2:8444", "anchor.example:8444"} {
		if isLoopbackListenAddress(address) {
			t.Fatalf("non-loopback address accepted: %s", address)
		}
	}
}

func TestSplitNonEmptyClientFingerprints(t *testing.T) {
	got := splitNonEmpty(" aa , ,bb, ")
	if len(got) != 2 || got[0] != "aa" || got[1] != "bb" {
		t.Fatalf("unexpected fingerprints: %#v", got)
	}
}
