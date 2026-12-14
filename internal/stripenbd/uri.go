package stripenbd

import (
	"errors"
	"net/url"
	"path/filepath"
)

// UnixSocketURI returns a QEMU NBD URI for the empty export on socketPath.
func UnixSocketURI(socketPath string) (string, error) {
	if !filepath.IsAbs(socketPath) || filepath.Clean(socketPath) != socketPath {
		return "", errors.New("striped NBD: socket path must be absolute and clean")
	}
	return "nbd+unix:///?socket=" + url.QueryEscape(socketPath), nil
}
