//go:build darwin

package supervisor

func startQEMUDescendantRecorder(string, string, <-chan struct{}) <-chan struct{} {
	ready := make(chan struct{})
	close(ready)
	return ready
}

func recordLinuxDescendantSnapshot(string, string) {}
