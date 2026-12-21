package protocol

import (
	"fmt"
	"strconv"
	"strings"
)

const Version = "4.0.1"

func Major(version string) (byte, error) {
	major, _, ok := strings.Cut(version, ".")
	n, err := strconv.ParseUint(major, 10, 8)
	if !ok || err != nil {
		return 0, fmt.Errorf("invalid protocol major version in %q", version)
	}
	return byte(n), nil
}

func CheckVersion(peer byte) error {
	local, err := Major(Version)
	if err != nil {
		return err
	}
	if peer != local {
		return fmt.Errorf("%w: incompatible protocol major version: local %d, peer %d", ErrInvalidRequest, local, peer)
	}
	return nil
}
