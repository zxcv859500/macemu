//go:build !linux

package supervisor

// EnableChildSubreaper is a no-op outside Linux, where this process recovery
// mechanism is not available.
func EnableChildSubreaper() error { return nil }
