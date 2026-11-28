//go:build !windows || !(amd64 || arm64)

package collector

import (
	"errors"
	"time"
)

// newETW is only implemented for 64-bit Windows.
func newETW(time.Duration, Hooks) (Collector, error) {
	return nil, errors.New("ETW is only available on 64-bit Windows")
}
