//go:build !linux

package supervisor

func startQEMUDescendantRecorder(string, string, <-chan struct{}) <-chan struct{} { return nil }

func recordLinuxDescendantSnapshot(string, string) {}
