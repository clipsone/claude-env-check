//go:build !windows

package clash

import (
	"context"
	"errors"
	"net"
)

func dialNamedPipe(ctx context.Context, pipePath string) (net.Conn, error) {
	return nil, errors.New("named pipes are only supported on Windows")
}

func knownWindowsPipeEndpoints() []ControllerEndpoint {
	return nil
}
