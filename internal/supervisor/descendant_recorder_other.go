//go:build !linux

package supervisor

import "time"

func startQEMUDescendantRecorder(string, string, <-chan struct{}) <-chan struct{} { return nil }

func recordLinuxDescendantSnapshot(string, string) {}

func waitForLinuxQEMUProcessGroupAndDescendantsExit(string, string, time.Duration) error { return nil }
