package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

func TestTripCancelsAdmissionBeforeUpstreamIsAttached(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	breaker := NewCircuitBreaker(nil, nil)
	breaker.listener = listener
	defer breaker.Stop()
	open := GateState{Open: true, CountryCode: "US"}
	breaker.SetGate(open)
	client, peer := net.Pipe()
	defer peer.Close()
	defer client.Close()

	pending := breaker.admit(client, listener)
	if !pending.gate.Open || breaker.ActiveTunnels() != 1 {
		t.Fatal("request must be tracked from admission")
	}
	if err := peer.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	breaker.SetGate(GateState{TripReason: "Network changed"})
	if !errors.Is(pending.ctx.Err(), context.Canceled) || breaker.ActiveTunnels() != 0 {
		t.Fatal("trip must cancel and detach the request before it can connect upstream")
	}
	if n, err := peer.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("trip must close the client connection: read %d bytes, error %v", n, err)
	}
	if blocked := breaker.admit(client, listener); blocked.gate.Open || blocked.gate.TripReason != "Network changed" {
		t.Fatal("closed gate must reject new admissions")
	}

	breaker.SetGate(open)
	upstream, upstreamPeer := net.Pipe()
	defer upstream.Close()
	defer upstreamPeer.Close()
	if breaker.attachUpstream(pending.id, upstream) {
		t.Fatal("reopening the gate must not permit attaching a canceled request")
	}
	freshClient, freshPeer := net.Pipe()
	defer freshPeer.Close()
	if fresh := breaker.admit(freshClient, listener); !fresh.gate.Open || !breaker.attachUpstream(fresh.id, upstream) {
		t.Fatal("reopened gate must allow a new request")
	}
}
