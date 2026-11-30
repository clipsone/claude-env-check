package webui

import (
	"testing"
)

func TestClientRouteStateUsesCurrentConfigurationAndEvidence(t *testing.T) {
	for _, test := range []struct {
		configured, verified, tripped bool
		want                          string
	}{
		{false, false, false, "unconfigured"},
		{false, true, false, "unconfigured"},
		{true, false, false, "pending"},
		{true, true, true, "pending"},
		{true, true, false, "verified"},
	} {
		if got := clientRouteState(test.configured, test.verified, test.tripped); got != test.want {
			t.Errorf("clientRouteState(%t, %t, %t) = %q, want %q",
				test.configured, test.verified, test.tripped, got, test.want)
		}
	}
}
