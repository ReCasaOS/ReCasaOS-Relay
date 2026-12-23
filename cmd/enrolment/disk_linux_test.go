package main

import "testing"

func TestDiskUsed(t *testing.T) {
	pct, ok := diskUsed(t.TempDir())
	if !ok || pct < 0 || pct > 100 {
		t.Fatalf("%d %v", pct, ok)
	}
	if _, ok := diskUsed("/no/such/dir"); ok {
		t.Fatal("a missing folder has a usage")
	}
}
