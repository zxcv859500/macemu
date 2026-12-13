//go:build !linux

package supervisor

func startQEMUDescendantRecorder(string, string, <-chan struct{}) {}

func recordLinuxDescendantSnapshot(string, string) {}
