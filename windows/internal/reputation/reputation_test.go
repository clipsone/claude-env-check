package reputation

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestLookupOutcomeDistinguishesTimeoutFromNegativeAnswer(t *testing.T) {
	timeout := voteForLookup(ClassifySpamhausZen, nil, context.DeadlineExceeded)
	if timeout.Outcome != "unavailable" || timeout.Detail != "查询超时" {
		t.Fatalf("timeout should not count as a clean lookup: %+v", timeout)
	}
	negative := voteForLookup(ClassifyDroneBL, nil, &net.DNSError{IsNotFound: true})
	if negative.Outcome != "clean" {
		t.Fatalf("confirmed negative response should be a miss: %+v", negative)
	}
	partiallyChecked := Synthesize("192.0.2.1", []Vote{timeout, negative})
	if partiallyChecked.Severity != "unconfirmed" || partiallyChecked.BlacklistChecked != 1 ||
		!strings.Contains(partiallyChecked.Detail, "1/2") || !strings.Contains(partiallyChecked.Detail, "查询超时") {
		t.Fatalf("partial coverage must be visible: %+v", partiallyChecked)
	}
	noAnswers := Synthesize("192.0.2.1", []Vote{timeout})
	if noAnswers.Severity != "unconfirmed" || noAnswers.BlacklistChecked != 0 {
		t.Fatalf("no completed sources cannot be assessed: %+v", noAnswers)
	}
	confirmedHit := Synthesize("192.0.2.1", []Vote{timeout, ClassifyTorExit([]string{"127.0.0.2"})})
	if confirmedHit.Severity != "danger" || confirmedHit.BlacklistHits != 1 {
		t.Fatalf("missing sources should not downgrade a confirmed hit: %+v", confirmedHit)
	}
}

func TestSpamhausPublicDNSRateLimitPassesWhenThreeOtherSourcesAreClean(t *testing.T) {
	rep := Synthesize("198.51.100.10", []Vote{
		ClassifySpamhausZen([]string{"127.255.255.254"}),
		ClassifySpamhausDrop([]string{"127.255.255.254"}),
		ClassifyTorExit(nil),
		ClassifyDroneBL(nil),
		ClassifyUCEProtect(nil),
	})
	if rep.Severity != "ok" || rep.BlacklistChecked != 3 || !strings.Contains(rep.Headline, "0/3") {
		t.Fatalf("3/5 clean with only Spamhaus rate-limit should pass cleanly, got %+v", rep)
	}

	// If a non-Spamhaus source timed out, still unconfirmed
	timeoutRep := Synthesize("198.51.100.10", []Vote{
		ClassifySpamhausZen([]string{"127.255.255.254"}),
		ClassifySpamhausDrop(nil),
		ClassifyTorExit(nil),
		ClassifyDroneBL(nil),
		voteForLookup(ClassifyUCEProtect, nil, context.DeadlineExceeded),
	})
	if timeoutRep.Severity != "unconfirmed" {
		t.Fatalf("non-Spamhaus timeout must remain unconfirmed, got %+v", timeoutRep)
	}
}
