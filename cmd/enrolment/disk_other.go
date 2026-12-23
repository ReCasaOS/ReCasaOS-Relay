//go:build !linux

package main

// diskUsed is known on Linux only, where the relay runs.
func diskUsed(string) (int, bool) { return 0, false }
