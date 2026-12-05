//go:build windows

package clash

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

type pipeAddr string

func (a pipeAddr) Network() string { return "pipe" }
func (a pipeAddr) String() string  { return string(a) }

type namedPipeConn struct {
	f    *os.File
	path string
}

func (c *namedPipeConn) Read(b []byte) (int, error)  { return c.f.Read(b) }
func (c *namedPipeConn) Write(b []byte) (int, error) { return c.f.Write(b) }
func (c *namedPipeConn) Close() error                { return c.f.Close() }
func (c *namedPipeConn) LocalAddr() net.Addr         { return pipeAddr(c.path) }
func (c *namedPipeConn) RemoteAddr() net.Addr        { return pipeAddr(c.path) }
func (c *namedPipeConn) SetDeadline(t time.Time) error {
	return nil
}
func (c *namedPipeConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *namedPipeConn) SetWriteDeadline(t time.Time) error { return nil }

func dialNamedPipe(ctx context.Context, pipePath string) (net.Conn, error) {
	p := strings.TrimSpace(pipePath)
	if p == "" {
		return nil, errors.New("empty pipe path")
	}
	if !strings.HasPrefix(p, `\\.\pipe\`) {
		p = `\\.\pipe\` + strings.TrimLeft(p, `\`)
	}
	p16, err := windows.UTF16PtrFromString(p)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(
		p16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	return &namedPipeConn{f: os.NewFile(uintptr(h), p), path: p}, nil
}

func knownWindowsPipeEndpoints() []ControllerEndpoint {
	return []ControllerEndpoint{
		{ClientName: "Clash Verge Rev", PipePath: `\\.\pipe\verge-mihomo`, BaseURL: `pipe://verge-mihomo`},
		{ClientName: "Mihomo Party", PipePath: `\\.\pipe\mihomo-party`, BaseURL: `pipe://mihomo-party`},
		{ClientName: "Sparkle", PipePath: `\\.\pipe\sparkle`, BaseURL: `pipe://sparkle`},
		{ClientName: "Clash Verge", PipePath: `\\.\pipe\ClashVerge`, BaseURL: `pipe://ClashVerge`},
	}
}
