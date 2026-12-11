//go:build !linux && !darwin

package runtimeconfig

import "errors"

func readHostLimits() (HostLimits, error) {
	return HostLimits{}, errors.New("host limits: this operating system is not supported")
}
