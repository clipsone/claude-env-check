//go:build windows

package clash

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
)

func dialNamedPipe(ctx context.Context, pipePath string) (net.Conn, error) {
	p := strings.TrimSpace(pipePath)
	if p == "" {
		return nil, errors.New("empty pipe path")
	}
	if !strings.HasPrefix(p, `\\.\pipe\`) {
		p = `\\.\pipe\` + strings.TrimLeft(p, `\`)
	}
	return winio.DialPipeContext(ctx, p)
}

func knownWindowsPipeEndpoints() []ControllerEndpoint {
	return []ControllerEndpoint{
		{ClientName: "Clash Verge Rev", PipePath: `\\.\pipe\verge-mihomo`, BaseURL: `pipe://verge-mihomo`},
		{ClientName: "Mihomo Party", PipePath: `\\.\pipe\mihomo-party`, BaseURL: `pipe://mihomo-party`},
		{ClientName: "Sparkle", PipePath: `\\.\pipe\sparkle`, BaseURL: `pipe://sparkle`},
		{ClientName: "Clash Verge", PipePath: `\\.\pipe\ClashVerge`, BaseURL: `pipe://ClashVerge`},
	}
}
