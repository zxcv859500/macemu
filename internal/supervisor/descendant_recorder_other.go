//go:build !linux && !darwin

package supervisor

import "time"

func startQEMUDescendantRecorder(string, string, <-chan struct{}) <-chan struct{} { return nil }

func recordLinuxDescendantSnapshot(string, string) {}

func waitForQEMUProcessGroupAndDescendantsExit(string, string, int, time.Duration) error { return nil }
