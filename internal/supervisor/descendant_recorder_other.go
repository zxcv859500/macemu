//go:build !linux && !darwin

package supervisor

import "time"

func startQEMUDescendantRecorder(_ string, _ string, _ <-chan struct{}, recorderDone ...chan<- struct{}) <-chan struct{} {
	closeQEMUDescendantRecorder(recorderDone)
	return nil
}

func recordLinuxDescendantSnapshot(string, string) {}

func waitForQEMUProcessGroupAndDescendantsExit(string, string, int, time.Duration) error { return nil }
