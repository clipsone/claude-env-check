package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // Embed IANA timezone DB so time.LoadLocation works on Windows!

	"github.com/clipsone/claude-env-check/windows/internal/proxy"
	"github.com/clipsone/claude-env-check/windows/internal/regions"
	"github.com/clipsone/claude-env-check/windows/internal/reputation"
	"github.com/clipsone/claude-env-check/windows/internal/sysenv"
)

type Reading struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"` // egress | network | claude | local
	Value    string `json:"value"`
	Detail   string `json:"detail,omitempty"`
	Severity string `json:"severity"` // ok | caution | danger | neutral | pending | unconfirmed
}

type RecommendedAction struct {
	ID       string `json:"id"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Guidance string `json:"guidance"`
}

type Verdict struct {
	Level            string              `json:"level"` // healthy | caution | risk | offlineOnly
	Headline         string              `json:"headline"`
	Summary          string              `json:"summary"`
	OKCount          int                 `json:"okCount"`
	CautionCount     int                 `json:"cautionCount"`
	DangerCount      int                 `json:"dangerCount"`
	PendingCount     int                 `json:"pendingCount"`
	UnconfirmedCount int                 `json:"unconfirmedCount"`
	Actions          []RecommendedAction `json:"actions"`
}

type Snapshot struct {
	CapturedAt          time.Time `json:"capturedAt"`
	Online              bool      `json:"online"`
	ProbeRoute          string    `json:"probeRoute"`
	ObservedExitIP      string    `json:"observedExitIP,omitempty"`
	ObservedExitCountry string    `json:"observedExitCountry,omitempty"`
	ObservedExitTZ      string    `json:"observedExitTZ,omitempty"`
	Readings            []Reading `json:"readings"`
	Verdict             Verdict   `json:"verdict"`
}

type GeoSource struct {
	Source      string `json:"source"`
	IP          string `json:"ip"`
	CountryCode string `json:"countryCode"`
	City        string `json:"city"`
	RegionName  string `json:"regionName"`
	ASN         int    `json:"asn"`
	Org         string `json:"org"`
	TimeZone    string `json:"timeZone"`
	Colo        string `json:"colo"`
	Warp        string `json:"warp,omitempty"`
	Err         string `json:"err,omitempty"`
}

type MultiSourceGeo struct {
	Sources        []GeoSource `json:"sources"`
	PrimaryIP      string      `json:"primaryIP"`
	PrimaryCountry string      `json:"primaryCountry"`
	PrimaryCity    string      `json:"primaryCity"`
	PrimaryRegion  string      `json:"primaryRegion"`
	PrimaryTZ      string      `json:"primaryTZ"`
	ASN            int         `json:"asn"`
	Org            string      `json:"org"`
	Colo           string      `json:"colo"`
	Warp           string      `json:"warp,omitempty"`
	NetworkKind    string      `json:"networkKind"` // residential | hosting | unknown
	Split          bool        `json:"split"`
	SplitCountries []string    `json:"splitCountries,omitempty"`
	AgreeCount     int         `json:"agreeCount"`
}

type DualStackReport struct {
	IPv4        string     `json:"ipv4,omitempty"`
	IPv6        string     `json:"ipv6,omitempty"`
	IPv6Geo     *GeoSource `json:"ipv6Geo,omitempty"`
	IPv6Err     error      `json:"-"`
	IPv6Timeout bool       `json:"ipv6Timeout,omitempty"`
}

type DNSProbeReport struct {
	FakeIPAddress       string
	RecursiveResolverIP string
	SecondaryResolverIP string
	ECSSubnet           string
	ProbeSource         string
	ResolverGeo         *GeoSource
	ECSGeo              *GeoSource
	DNSErr              error
	FakeIPErr           error
}

type ExitSample struct {
	CapturedAt  time.Time `json:"capturedAt"`
	IP          string    `json:"ip"`
	CountryCode string    `json:"countryCode"`
	ASN         int       `json:"asn,omitempty"`
	Org         string    `json:"org,omitempty"`
	NetworkKind string    `json:"networkKind"`
	ProbePath   string    `json:"probePath"`
}

type ExitDriftSummary struct {
	SampleCount           int          `json:"sampleCount"`
	UniqueIPCount         int          `json:"uniqueIPCount"`
	IPChanges             int          `json:"ipChanges"`
	CountryChanges        int          `json:"countryChanges"`
	GuardedCountryChanges int          `json:"guardedCountryChanges"`
	Countries             []string     `json:"countries"`
	RecentSamples         []ExitSample `json:"recentSamples"`
}

type ExitHistoryStore struct {
	mu      sync.Mutex
	path    string
	samples []ExitSample
}

func NewExitHistoryStore(stateDir string) *ExitHistoryStore {
	s := &ExitHistoryStore{path: filepath.Join(stateDir, "exit-history.json")}
	s.load()
	return s
}

func (h *ExitHistoryStore) load() {
	raw, err := os.ReadFile(h.path)
	if err != nil {
		return
	}
	var items []ExitSample
	if json.Unmarshal(raw, &items) == nil {
		h.samples = pruneSamples(items, time.Now())
	}
}

func pruneSamples(items []ExitSample, now time.Time) []ExitSample {
	cutoff := now.Add(-48 * time.Hour)
	out := make([]ExitSample, 0, len(items))
	for _, s := range items {
		if s.CapturedAt.After(cutoff) {
			out = append(out, s)
		}
	}
	if len(out) > 200 {
		out = out[len(out)-200:]
	}
	return out
}

func (h *ExitHistoryStore) Record(sample ExitSample) ExitDriftSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.samples = pruneSamples(append(h.samples, sample), time.Now())
	_ = h.saveLocked()
	return summarizeSamples(h.samples)
}

func (h *ExitHistoryStore) Summary() ExitDriftSummary {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.samples = pruneSamples(h.samples, time.Now())
	return summarizeSamples(h.samples)
}

func (h *ExitHistoryStore) Clear() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.samples = nil
	_ = os.Remove(h.path)
}

func (h *ExitHistoryStore) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(h.path), 0o700); err != nil {
		return err
	}
	data, _ := json.Marshal(h.samples)
	tmp := h.path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}

func summarizeSamples(samples []ExitSample) ExitDriftSummary {
	if len(samples) == 0 {
		return ExitDriftSummary{}
	}
	ips := map[string]bool{}
	var countries []string
	var lastIP, lastCC, lastGuardedCC string
	ipChanges, ccChanges, guardedChanges := 0, 0, 0
	for _, s := range samples {
		ips[s.IP] = true
		if lastIP != "" && lastIP != s.IP {
			ipChanges++
		}
		lastIP = s.IP
		if s.CountryCode != "" {
			if len(countries) == 0 || countries[len(countries)-1] != s.CountryCode {
				countries = append(countries, s.CountryCode)
			}
			if lastCC != "" && lastCC != s.CountryCode {
				ccChanges++
			}
			lastCC = s.CountryCode
			if strings.Contains(s.ProbePath, "保护代理") || strings.Contains(s.ProbePath, "熔断守卫") {
				if lastGuardedCC != "" && lastGuardedCC != s.CountryCode {
					guardedChanges++
				}
				lastGuardedCC = s.CountryCode
			}
		}
	}
	recent := make([]ExitSample, 0, len(samples))
	for i := len(samples) - 1; i >= 0; i-- {
		recent = append(recent, samples[i])
	}
	return ExitDriftSummary{
		SampleCount:           len(samples),
		UniqueIPCount:         len(ips),
		IPChanges:             ipChanges,
		CountryChanges:        ccChanges,
		GuardedCountryChanges: guardedChanges,
		Countries:             countries,
		RecentSamples:         recent,
	}
}

// Unified ASN/org residential vs hosting classifier (1:1 parity with macOS ExitClassifier)
var hostingASNs = map[int]bool{
	906: true, 8075: true, 9009: true, 12876: true, 13335: true, 14061: true,
	14618: true, 15169: true, 16265: true, 16276: true, 16509: true, 20473: true,
	21859: true, 24940: true, 25820: true, 28753: true, 31898: true, 36007: true,
	36352: true, 37963: true, 45090: true, 45102: true, 45103: true, 47583: true,
	51167: true, 53667: true, 60068: true, 60781: true, 63949: true, 132203: true,
	135377: true, 136907: true, 199524: true, 212238: true, 396982: true,
}

var anycastDNSASNs = map[int]bool{
	13335: true, // Cloudflare 1.1.1.1
	15169: true, // Google 8.8.8.8
	19281: true, // Quad9 9.9.9.9
	36692: true, // Cisco OpenDNS
}

func ClassifyNetwork(asn int, org string) string {
	lower := strings.ToLower(strings.TrimSpace(org))
	if asn == 16591 || strings.Contains(lower, "google fiber") {
		return "residential"
	}
	if hostingASNs[asn] {
		return "hosting"
	}
	if lower != "" {
		if strings.Contains(lower, "google") && !strings.Contains(lower, "fiber") {
			return "hosting"
		}
		for _, kw := range []string{
			"amazon", "aws", "azure", "microsoft", "digitalocean", "vultr", "choopa",
			"linode", "akamai", "hetzner", "ovh", "oracle", "alibaba", "aliyun", "tencent",
			"huawei", "ucloud", "cloudflare", "fastly", "contabo", "datacenter", "data center",
			"hosting", "colocrossing", "m247", "datapacket", "leaseweb", "datacamp", "bandwagon",
			"zenlayer", "scaleway", "gcore", "dmit", "frantech", "vps",
		} {
			if strings.Contains(lower, kw) {
				return "hosting"
			}
		}
		for _, kw := range []string{
			"comcast", "xfinity", "verizon", "at&t", "charter", "spectrum", "cox", "rogers",
			"ntt", "kddi", "softbank", "singtel", "starhub", "chunghwa", "hinet", "bt ",
			"deutsche telekom", "vodafone", "orange", "swisscom", "telstra", "fiber", "broadband", "telecom",
		} {
			if strings.Contains(lower, kw) {
				return "residential"
			}
		}
	}
	return "unknown"
}

func IsFakeIP(ipStr string) bool {
	ip := net.ParseIP(ipStr).To4()
	if ip == nil {
		return false
	}
	return ip[0] == 198 && (ip[1] == 18 || ip[1] == 19)
}

func isPublicIP(ipStr string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipStr))
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified() && !IsFakeIP(ipStr)
}

func ProbeMultiSourceGeo(proxyPort int, proto proxy.UpstreamProtocol) MultiSourceGeo {
	client := proxy.MakeHTTPClient(proxyPort, proto, 7*time.Second)
	sources := make([]GeoSource, 3)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); sources[0] = fetchIPWho(client, "") }()
	go func() { defer wg.Done(); sources[1] = fetchIPInfoOrSB(client, "") }()
	go func() { defer wg.Done(); sources[2] = fetchCFTrace(client) }()
	wg.Wait()

	var usable []GeoSource
	for _, s := range sources {
		if s.IP != "" && s.CountryCode != "" {
			usable = append(usable, s)
		}
	}
	rep := MultiSourceGeo{Sources: sources, NetworkKind: "unknown"}
	if len(usable) == 0 {
		return rep
	}
	primary := usable[0]
	for _, s := range usable {
		if s.Source != "Cloudflare Trace" {
			primary = s
			break
		}
	}
	rep.PrimaryIP = primary.IP
	rep.PrimaryCountry = primary.CountryCode
	rep.PrimaryCity = primary.City
	rep.PrimaryRegion = primary.RegionName
	rep.PrimaryTZ = primary.TimeZone
	rep.ASN = primary.ASN
	rep.Org = primary.Org
	for _, s := range usable {
		if s.Colo != "" {
			rep.Colo = s.Colo
		}
		if s.Warp != "" {
			rep.Warp = s.Warp
		}
		if rep.ASN == 0 && s.ASN != 0 {
			rep.ASN = s.ASN
		}
		if rep.Org == "" && s.Org != "" {
			rep.Org = s.Org
		}
		if rep.PrimaryTZ == "" && s.TimeZone != "" {
			rep.PrimaryTZ = s.TimeZone
		}
	}
	rep.NetworkKind = ClassifyNetwork(rep.ASN, rep.Org)

	ccSet := map[string]bool{}
	for _, s := range usable {
		ccSet[s.CountryCode] = true
	}
	if len(ccSet) > 1 {
		rep.Split = true
		for c := range ccSet {
			rep.SplitCountries = append(rep.SplitCountries, c)
		}
		sort.Strings(rep.SplitCountries)
	} else {
		rep.AgreeCount = len(usable)
	}
	return rep
}

func LookupIPGeo(ip string, proxyPort int, proto proxy.UpstreamProtocol) *GeoSource {
	clean := strings.TrimSpace(ip)
	if !isPublicIP(clean) {
		return nil
	}
	client := proxy.MakeHTTPClient(proxyPort, proto, 5*time.Second)
	s := fetchIPWho(client, clean)
	if s.CountryCode != "" {
		return &s
	}
	s2 := fetchIPInfoOrSB(client, clean)
	if s2.CountryCode != "" {
		return &s2
	}
	return nil
}

func fetchCFTrace(c *http.Client) GeoSource {
	res := GeoSource{Source: "Cloudflare Trace"}
	resp, err := c.Get("https://www.cloudflare.com/cdn-cgi/trace")
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		res.Err = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	body, _ := io.ReadAll(resp.Body)
	for _, line := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			switch strings.TrimSpace(k) {
			case "ip":
				res.IP = strings.TrimSpace(v)
			case "loc":
				res.CountryCode = regions.Normalize(v)
			case "colo":
				res.Colo = strings.TrimSpace(v)
			case "warp":
				res.Warp = strings.TrimSpace(v)
			}
		}
	}
	return res
}

func fetchIPWho(c *http.Client, targetIP string) GeoSource {
	res := GeoSource{Source: "ipwho.is"}
	endpoint := "https://ipwho.is/"
	if targetIP != "" {
		endpoint = "https://ipwho.is/" + url.PathEscape(targetIP)
	}
	resp, err := c.Get(endpoint)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		res.Err = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	var obj struct {
		Success     bool   `json:"success"`
		IP          string `json:"ip"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
		Connection  struct {
			ASN int    `json:"asn"`
			Org string `json:"org"`
			ISP string `json:"isp"`
		} `json:"connection"`
		Timezone struct {
			ID string `json:"id"`
		} `json:"timezone"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&obj); err != nil || !obj.Success {
		res.Err = "解析失败"
		return res
	}
	res.IP = obj.IP
	res.CountryCode = regions.Normalize(obj.CountryCode)
	res.RegionName = obj.Region
	res.City = obj.City
	res.ASN = obj.Connection.ASN
	res.Org = obj.Connection.Org
	if res.Org == "" {
		res.Org = obj.Connection.ISP
	}
	res.TimeZone = obj.Timezone.ID
	return res
}

func fetchIPInfoOrSB(c *http.Client, targetIP string) GeoSource {
	res := GeoSource{Source: "ipinfo.io"}
	infoURL := "https://ipinfo.io/json"
	if targetIP != "" {
		infoURL = "https://ipinfo.io/" + url.PathEscape(targetIP) + "/json"
	}
	resp, err := c.Get(infoURL)
	if err == nil && resp.StatusCode == 200 {
		defer resp.Body.Close()
		var obj struct {
			IP       string `json:"ip"`
			Country  string `json:"country"`
			Region   string `json:"region"`
			City     string `json:"city"`
			Org      string `json:"org"`
			Timezone string `json:"timezone"`
		}
		if json.NewDecoder(resp.Body).Decode(&obj) == nil && obj.IP != "" && obj.Country != "" {
			res.IP = obj.IP
			res.CountryCode = regions.Normalize(obj.Country)
			res.RegionName = obj.Region
			res.City = obj.City
			res.TimeZone = obj.Timezone
			if strings.HasPrefix(obj.Org, "AS") {
				if sp := strings.IndexByte(obj.Org, ' '); sp > 2 {
					res.ASN, _ = strconv.Atoi(obj.Org[2:sp])
					res.Org = strings.TrimSpace(obj.Org[sp+1:])
				}
			} else {
				res.Org = obj.Org
			}
			return res
		}
	} else if resp != nil {
		_ = resp.Body.Close()
	}

	res.Source = "api.ip.sb"
	sbURL := "https://api.ip.sb/geoip"
	if targetIP != "" {
		sbURL = "https://api.ip.sb/geoip/" + url.PathEscape(targetIP)
	}
	req, _ := http.NewRequest(http.MethodGet, sbURL, nil)
	req.Header.Set("User-Agent", "ClaudeEnvironmentCheck/1.3")
	resp2, err := c.Do(req)
	if err != nil {
		res.Err = err.Error()
		return res
	}
	defer resp2.Body.Close()
	var sb struct {
		IP          string `json:"ip"`
		CountryCode string `json:"country_code"`
		Region      string `json:"region"`
		City        string `json:"city"`
		ASN         int    `json:"asn"`
		ASNOrg      string `json:"asn_organization"`
		Timezone    string `json:"timezone"`
	}
	if json.NewDecoder(resp2.Body).Decode(&sb) == nil {
		res.IP = sb.IP
		res.CountryCode = regions.Normalize(sb.CountryCode)
		res.RegionName = sb.Region
		res.City = sb.City
		res.ASN = sb.ASN
		res.Org = sb.ASNOrg
		res.TimeZone = sb.Timezone
	}
	return res
}

func ProbeClaudeAPI(proxyPort int, proto proxy.UpstreamProtocol) (int, int64, error) {
	c := proxy.MakeHTTPClient(proxyPort, proto, 7*time.Second)
	req, _ := http.NewRequest(http.MethodGet, "https://api.anthropic.com/v1/models", nil)
	req.Header.Set("anthropic-version", "2023-06-01")
	t0 := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, max(1, time.Since(t0).Milliseconds()), nil
}

func ProbeClaudeWeb(proxyPort int, proto proxy.UpstreamProtocol) (int, int64, bool, error) {
	c := proxy.MakeHTTPClient(proxyPort, proto, 7*time.Second)
	req, _ := http.NewRequest(http.MethodHead, "https://claude.ai/", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
	t0 := time.Now()
	resp, err := c.Do(req)
	if err != nil {
		return 0, 0, false, err
	}
	defer resp.Body.Close()
	isCFChallenge := strings.EqualFold(resp.Header.Get("cf-mitigated"), "challenge") ||
		(resp.StatusCode == 403 && strings.Contains(strings.ToLower(resp.Header.Get("server")), "cloudflare"))
	return resp.StatusCode, max(1, time.Since(t0).Milliseconds()), isCFChallenge, nil
}

func ProbeDualStack(proxyPort int, proto proxy.UpstreamProtocol) DualStackReport {
	c := proxy.MakeHTTPClient(proxyPort, proto, 4500*time.Millisecond)
	var rep DualStackReport
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if ip, _ := fetchIpify(c, "https://api4.ipify.org?format=json"); ip != "" && net.ParseIP(ip).To4() != nil {
			rep.IPv4 = ip
		}
	}()
	go func() {
		defer wg.Done()
		ip, err := fetchIpify(c, "https://api6.ipify.org?format=json")
		if err != nil {
			rep.IPv6Err = err
			rep.IPv6Timeout = probeTimedOut(err)
			return
		}
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() == nil {
			rep.IPv6 = ip
		}
	}()
	wg.Wait()
	if rep.IPv6 != "" {
		rep.IPv6Geo = LookupIPGeo(rep.IPv6, proxyPort, proto)
	}
	return rep
}

func fetchIpify(c *http.Client, endpoint string) (string, error) {
	resp, err := c.Get(endpoint)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var obj struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&obj); err != nil {
		return "", err
	}
	return strings.TrimSpace(obj.IP), nil
}

func ProbeDNSLeak(ctx context.Context, proxyPort int, proto proxy.UpstreamProtocol, now time.Time) DNSProbeReport {
	var rep DNSProbeReport
	var akaNS, akaIP, akaECS, googleIP string
	var wg sync.WaitGroup
	wg.Add(3)

	go func() {
		defer wg.Done()
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		txts, err := net.DefaultResolver.LookupTXT(probeCtx, "whoami.ds.akahelp.net")
		rep.DNSErr = err
		if err == nil {
			for _, t := range txts {
				fields := strings.Fields(strings.ReplaceAll(t, "\"", " "))
				for i := 0; i+1 < len(fields); i++ {
					switch fields[i] {
					case "ns":
						akaNS = fields[i+1]
					case "ip":
						akaIP = fields[i+1]
					case "ecs":
						akaECS = fields[i+1]
					}
				}
			}
		}
	}()

	go func() {
		defer wg.Done()
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		txts, err := net.DefaultResolver.LookupTXT(probeCtx, "o-o.myaddr.l.google.com")
		if err == nil {
			for _, t := range txts {
				for _, tok := range strings.Fields(strings.ReplaceAll(t, "\"", " ")) {
					if net.ParseIP(tok) != nil {
						googleIP = tok
						return
					}
				}
			}
		}
	}()

	go func() {
		defer wg.Done()
		sub := fmt.Sprintf("envcheck-%d.claude.ai", now.UnixNano()%100000)
		probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		ips, err := net.DefaultResolver.LookupIP(probeCtx, "ip4", sub)
		rep.FakeIPErr = err
		if err == nil && len(ips) > 0 {
			rep.FakeIPAddress = ips[0].String()
		}
	}()
	wg.Wait()

	if akaNS != "" {
		rep.RecursiveResolverIP = akaNS
		rep.ProbeSource = "whoami.ds.akahelp.net"
	} else if akaIP != "" {
		rep.RecursiveResolverIP = akaIP
		rep.ProbeSource = "whoami.ds.akahelp.net"
	} else if googleIP != "" {
		rep.RecursiveResolverIP = googleIP
		rep.ProbeSource = "o-o.myaddr.l.google.com"
		rep.DNSErr = nil
	}
	if googleIP != "" && googleIP != rep.RecursiveResolverIP {
		rep.SecondaryResolverIP = googleIP
	}
	rep.ECSSubnet = akaECS

	// Resolve GeoIP for DNS recursive resolver and ECS subnet in parallel
	var geoWG sync.WaitGroup
	if isPublicIP(rep.RecursiveResolverIP) {
		geoWG.Add(1)
		go func() {
			defer geoWG.Done()
			rep.ResolverGeo = LookupIPGeo(rep.RecursiveResolverIP, proxyPort, proto)
		}()
	}
	if ecsIP := extractIPFromCIDR(rep.ECSSubnet); isPublicIP(ecsIP) {
		geoWG.Add(1)
		go func() {
			defer geoWG.Done()
			rep.ECSGeo = LookupIPGeo(ecsIP, proxyPort, proto)
		}()
	}
	geoWG.Wait()
	return rep
}

func extractIPFromCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if ip, _, ok := strings.Cut(s, "/"); ok {
		s = ip
	}
	if net.ParseIP(s) != nil {
		return s
	}
	return ""
}

// ClaudeSettingsManager handles safe atomic backup & restore of ~/.claude/settings.json on Windows/Unix.
type SettingsBackup struct {
	Version         int               `json:"version"`
	Mode            string            `json:"mode"`
	GuardPort       int               `json:"guardPort"`
	UpstreamPort    int               `json:"upstreamPort"`
	HadSettingsFile bool              `json:"hadSettingsFile"`
	OriginalEnv     map[string]any    `json:"originalEnv"`
	AppliedEnv      map[string]string `json:"appliedEnv"`
	SavedAt         time.Time         `json:"savedAt"`
}

func ClaudeSettingsPath(home string) string {
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	return filepath.Join(home, ".claude", "settings.json")
}

func ApplyGuardSettings(home, stateDir string, guardPort, upstreamPort int, extraEnv map[string]string) error {
	settingsPath := ClaudeSettingsPath(home)
	backupPath := filepath.Join(stateDir, "claude-settings-backup.json")
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return err
	}

	root := map[string]any{}
	raw, err := os.ReadFile(settingsPath)
	hadFile := err == nil
	if hadFile && len(strings.TrimSpace(string(raw))) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return fmt.Errorf("settings.json 格式无效，已中止修改: %w", err)
		}
	}
	envMap, _ := root["env"].(map[string]any)
	if envMap == nil {
		envMap = map[string]any{}
	}

	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", guardPort)
	applied := map[string]string{
		"HTTP_PROXY":  proxyURL,
		"HTTPS_PROXY": proxyURL,
		"http_proxy":  proxyURL,
		"https_proxy": proxyURL,
	}
	for k, v := range extraEnv {
		applied[k] = v
	}

	if _, err := os.Stat(backupPath); os.IsNotExist(err) {
		origEnv := map[string]any{}
		for k := range applied {
			if val, exists := envMap[k]; exists {
				origEnv[k] = val
			}
		}
		b := SettingsBackup{
			Version: 3, Mode: "guardProxy", GuardPort: guardPort, UpstreamPort: upstreamPort,
			HadSettingsFile: hadFile, OriginalEnv: origEnv, AppliedEnv: applied, SavedAt: time.Now(),
		}
		bBytes, _ := json.MarshalIndent(b, "", "  ")
		if err := os.WriteFile(backupPath+".tmp", bBytes, 0o600); err != nil {
			return err
		}
		if err := os.Rename(backupPath+".tmp", backupPath); err != nil {
			return err
		}
	}

	for k, v := range applied {
		envMap[k] = v
	}
	root["env"] = envMap
	out, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(settingsPath+".tmp", append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(settingsPath+".tmp", settingsPath)
}

func RestoreGuardSettings(home, stateDir string) error {
	backupPath := filepath.Join(stateDir, "claude-settings-backup.json")
	rawBackup, err := os.ReadFile(backupPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var b SettingsBackup
	if err := json.Unmarshal(rawBackup, &b); err != nil {
		return errors.New("备份文件损坏")
	}
	settingsPath := ClaudeSettingsPath(home)
	raw, err := os.ReadFile(settingsPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if err == nil {
		root := map[string]any{}
		if err := json.Unmarshal(raw, &root); err != nil {
			return fmt.Errorf("无法恢复 settings.json，已保留备份: %w", err)
		}
		if envMap, ok := root["env"].(map[string]any); ok {
			for k, appliedVal := range b.AppliedEnv {
				if cur, ok := envMap[k].(string); ok && cur == appliedVal {
					if orig, existed := b.OriginalEnv[k]; existed {
						envMap[k] = orig
					} else {
						delete(envMap, k)
					}
				}
			}
			if len(envMap) == 0 {
				delete(root, "env")
			}
		}
		if !b.HadSettingsFile && len(root) == 0 {
			if err := os.Remove(settingsPath); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else {
			out, err := json.MarshalIndent(root, "", "  ")
			if err != nil {
				return err
			}
			if err := os.WriteFile(settingsPath+".tmp", append(out, '\n'), 0o600); err != nil {
				return err
			}
			if err := os.Rename(settingsPath+".tmp", settingsPath); err != nil {
				return err
			}
		}
	}
	if err := os.Remove(backupPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func ReadConfiguredProcessEnv(home string) (proxyVal, processTZ string) {
	raw, err := os.ReadFile(ClaudeSettingsPath(home))
	if err != nil {
		return "", ""
	}
	var root struct {
		Env map[string]string `json:"env"`
	}
	if json.Unmarshal(raw, &root) != nil {
		return "", ""
	}
	proxyVal = root.Env["HTTPS_PROXY"]
	if proxyVal == "" {
		proxyVal = root.Env["HTTP_PROXY"]
	}
	processTZ = root.Env["TZ"]
	return proxyVal, processTZ
}

func probeTimedOut(err error) bool {
	if err == nil {
		return false
	}
	var networkErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &networkErr) && networkErr.Timeout())
}

func buildAPIReading(online bool, code int, ms int64, err error) Reading {
	reading := Reading{ID: "api", Title: "Claude API", Category: "egress"}
	switch {
	case !online:
		reading.Value, reading.Severity = "待联网检测", "pending"
	case probeTimedOut(err):
		reading.Value, reading.Severity, reading.Detail = "无法确认", "unconfirmed", "请求超时"
	case err != nil:
		reading.Value, reading.Severity, reading.Detail = "连接失败", "danger", err.Error()
	default:
		reading.Value = fmt.Sprintf("HTTP %d · %d ms", code, ms)
		switch {
		case code >= 200 && code <= 299:
			reading.Severity, reading.Detail = "ok", "API 端点正常响应"
		case code == 401:
			reading.Severity, reading.Detail = "ok", "端点可达（401 为无密钥鉴权预期响应）"
		case code == 403:
			reading.Severity, reading.Detail = "danger", "出口 IP 或地区被 Anthropic / WAF 拒绝"
		case code == 407:
			reading.Severity, reading.Detail = "danger", "代理服务器要求身份认证"
		case code == 429 || code >= 500:
			reading.Severity, reading.Detail = "caution", "上游限流或临时异常"
		default:
			reading.Severity = "neutral"
		}
	}
	return reading
}

func buildWebReading(online bool, code int, ms int64, isCFChallenge, egressSupported, apiOK bool, err error) Reading {
	reading := Reading{ID: "claudeWeb", Title: "Claude Web", Category: "egress"}
	switch {
	case !online:
		reading.Value, reading.Severity = "待联网检测", "pending"
	case probeTimedOut(err):
		reading.Value, reading.Severity, reading.Detail = "无法确认", "unconfirmed", "claude.ai 请求超时"
	case err != nil:
		reading.Value, reading.Severity, reading.Detail = "连接失败", "danger", err.Error()
	default:
		reading.Value = fmt.Sprintf("HTTP %d · %d ms", code, ms)
		if code >= 200 && code <= 399 {
			reading.Severity, reading.Detail = "ok", "claude.ai 网页入口可达"
		} else if code == 403 && isCFChallenge && egressSupported && apiOK {
			reading.Value = fmt.Sprintf("HTTP 403 (CF 质询) · %d ms", ms)
			reading.Severity = "neutral"
			reading.Detail = "Cloudflare 正常浏览器质询（出口地区合规且 API 可达，正常通过浏览器打开 claude.ai 即可）"
		} else if code == 403 {
			reading.Severity, reading.Detail = "caution", "Cloudflare 人机质询或地区拦截（无浏览器指纹的 HEAD 请求触发 403 较常见，需结合出口地区判断）"
		} else {
			reading.Severity = "caution"
		}
	}
	return reading
}

func buildExitQualityReading(online bool, geo MultiSourceGeo) Reading {
	r := Reading{ID: "exitQuality", Title: "出口网络属性", Category: "egress"}
	if !online {
		r.Value, r.Severity = "待联网检测", "pending"
		return r
	}
	if geo.PrimaryIP == "" {
		r.Value, r.Severity = "无出口信息", "neutral"
		return r
	}
	var metaParts []string
	if geo.ASN > 0 {
		metaParts = append(metaParts, fmt.Sprintf("AS%d", geo.ASN))
	}
	if geo.Org != "" {
		metaParts = append(metaParts, geo.Org)
	}
	meta := strings.Join(metaParts, " · ")
	switch geo.NetworkKind {
	case "residential":
		r.Value, r.Severity = "住宅 / 宽带网络（推断）", "ok"
		if meta != "" {
			r.Detail = meta
		} else {
			r.Detail = "运营商特征倾向住宅/宽带线路"
		}
	case "hosting":
		r.Value, r.Severity = "数据中心 / 云机房（推断）", "caution"
		if meta != "" {
			r.Detail = meta + " · 部分云/机房段更容易触发风控验证"
		} else {
			r.Detail = "识别为云厂商或机房段 · 部分云/机房段更容易触发风控验证"
		}
	default:
		r.Value, r.Severity = "网络属性未明确分类", "neutral"
		if meta != "" {
			r.Detail = meta + " · 不猜测住宅或机房"
		} else {
			r.Detail = "GeoIP 源未返回 ASN/组织信息"
		}
	}
	return r
}

func buildIPv6Reading(online bool, ds DualStackReport, geo MultiSourceGeo) Reading {
	r := Reading{ID: "ipv6", Title: "IPv6 双栈防泄漏", Category: "egress"}
	if !online {
		r.Value, r.Severity = "待联网检测", "pending"
		return r
	}
	if ds.IPv6 == "" {
		if ds.IPv6Timeout {
			if geo.PrimaryIP != "" {
				r.Value, r.Severity, r.Detail = "未检测到可用 IPv6", "neutral", "IPv6 探测超时（当前代理通常仅支持 IPv4，不存在双栈绕过泄漏）"
				return r
			}
			r.Value, r.Severity, r.Detail = "无法确认", "unconfirmed", "公网 IPv6 探测超时"
			return r
		}
		r.Value, r.Severity, r.Detail = "未检测到公网 IPv6", "ok", "当前路径无公网 IPv6 出口，不存在双栈绕过泄漏风险"
		return r
	}
	v6CC := ""
	if ds.IPv6Geo != nil {
		v6CC = ds.IPv6Geo.CountryCode
	}
	sup := regions.Support(v6CC)
	regName := regions.DisplayName(v6CC)
	if sup == regions.Unsupported {
		r.Value = fmt.Sprintf("%s · %s（不支持地区）", ds.IPv6, regName)
		r.Severity = "danger"
		r.Detail = "IPv6 出口落在不支持地区，访问双栈域名时极易绕过 IPv4 代理暴露真实位置"
		return r
	}
	if geo.PrimaryCountry != "" && v6CC != "" && geo.PrimaryCountry != v6CC {
		r.Value = fmt.Sprintf("%s · %s ≠ IPv4(%s)", ds.IPv6, regName, geo.PrimaryCountry)
		r.Severity = "caution"
		r.Detail = "IPv6 与 IPv4 出口国家不一致，双栈请求可能触发跨国异常"
		return r
	}
	if sup == regions.Supported {
		r.Value = fmt.Sprintf("%s · %s", ds.IPv6, regName)
		r.Severity = "ok"
		r.Detail = "IPv6 与主出口一致且位于 Anthropic 支持地区"
		return r
	}
	r.Value = fmt.Sprintf("%s · 归属待确认", ds.IPv6)
	r.Severity = "caution"
	r.Detail = "检测到公网 IPv6 出口，但未能查得其归属国家"
	return r
}

func buildDNSReading(online bool, dnsRep DNSProbeReport, geo MultiSourceGeo, usesExplicitProxy bool) Reading {
	r := Reading{ID: "dns", Title: "真实 DNS 递归出口", Category: "network"}
	if !online {
		r.Value, r.Severity = "待联网检测", "pending"
		return r
	}
	if dnsRep.RecursiveResolverIP == "" {
		detail := "系统解析器未返回可用的递归 DNS 出口数据"
		if probeTimedOut(dnsRep.DNSErr) {
			detail = "DNS 递归出口查询超时"
		}
		r.Value, r.Severity, r.Detail = "无法确认", "unconfirmed", detail
		return r
	}

	dnsCC := ""
	dnsASN := 0
	dnsOrg := ""
	if dnsRep.ResolverGeo != nil {
		dnsCC = dnsRep.ResolverGeo.CountryCode
		dnsASN = dnsRep.ResolverGeo.ASN
		dnsOrg = dnsRep.ResolverGeo.Org
	}
	ecsCC := ""
	if dnsRep.ECSGeo != nil {
		ecsCC = dnsRep.ECSGeo.CountryCode
	}
	dnsSupport := regions.Support(dnsCC)
	ecsUnsupported := dnsRep.ECSSubnet != "" && regions.Support(ecsCC) == regions.Unsupported
	fakeIPActive := IsFakeIP(dnsRep.FakeIPAddress)

	var detailParts []string
	if dnsRep.ProbeSource != "" {
		detailParts = append(detailParts, "探测源 "+dnsRep.ProbeSource)
	}
	if dnsASN > 0 {
		detailParts = append(detailParts, fmt.Sprintf("AS%d", dnsASN))
	}
	if dnsOrg != "" {
		detailParts = append(detailParts, dnsOrg)
	}
	if dnsRep.ECSSubnet != "" {
		tag := ""
		if ecsCC != "" {
			tag = " (" + ecsCC + ")"
		}
		detailParts = append(detailParts, "ECS "+dnsRep.ECSSubnet+tag)
	}

	isProxyOnlyNoTUN := usesExplicitProxy && !fakeIPActive
	if dnsSupport == regions.Unsupported || ecsUnsupported {
		if isProxyOnlyNoTUN {
			detailParts = append(detailParts, "当前经代理访问 Claude，域名由远端代理节点解析，不受本机直连 DNS 影响（如需接管全系统直连流量可开 TUN）")
			r.Value = fmt.Sprintf("%s · %s（本机直连 DNS）", dnsRep.RecursiveResolverIP, regions.DisplayName(dnsCC))
			r.Severity = "neutral"
			r.Detail = strings.Join(detailParts, " · ")
			return r
		}
		if ecsUnsupported {
			detailParts = append(detailParts, "检测到 EDNS Client Subnet 暴露不支持地区网段")
		} else {
			detailParts = append(detailParts, "递归 DNS 位于不支持地区，存在 DNS 泄漏风险")
		}
		r.Value = fmt.Sprintf("%s · %s（疑似泄漏）", dnsRep.RecursiveResolverIP, regions.DisplayName(dnsCC))
		r.Severity = "danger"
		r.Detail = strings.Join(detailParts, " · ")
		return r
	}

	if geo.PrimaryCountry != "" && dnsCC != "" && geo.PrimaryCountry != dnsCC {
		if anycastDNSASNs[dnsASN] {
			detailParts = append(detailParts, "公共 Anycast 解析器（经支持地区出口）")
			r.Value = fmt.Sprintf("%s · %s", dnsRep.RecursiveResolverIP, regions.DisplayName(dnsCC))
			r.Severity = "ok"
			r.Detail = strings.Join(detailParts, " · ")
			return r
		}
		detailParts = append(detailParts, fmt.Sprintf("DNS 归属 %s 与主出口 %s 不同，建议保持同地区解析", dnsCC, geo.PrimaryCountry))
		r.Value = fmt.Sprintf("%s · %s（跨区解析）", dnsRep.RecursiveResolverIP, regions.DisplayName(dnsCC))
		r.Severity = "caution"
		r.Detail = strings.Join(detailParts, " · ")
		return r
	}

	if dnsSupport == regions.Supported {
		detailParts = append(detailParts, "DNS 递归出口位于支持地区，未发现泄漏")
		r.Value = fmt.Sprintf("%s · %s", dnsRep.RecursiveResolverIP, regions.DisplayName(dnsCC))
		r.Severity = "ok"
		r.Detail = strings.Join(detailParts, " · ")
		return r
	}

	r.Value = dnsRep.RecursiveResolverIP
	if dnsCC != "" {
		r.Value += " · " + regions.DisplayName(dnsCC)
	}
	r.Severity = "neutral"
	r.Detail = strings.Join(detailParts, " · ")
	return r
}

func buildTimeZoneReading(now time.Time, online bool, exitTZID, processTZ string) Reading {
	tzName, tzOff := now.Zone()
	tzVal := fmt.Sprintf("%s (UTC%+d)", tzName, tzOff/3600)
	tzSev := "neutral"
	tzDet := "联网检测后自动与出口时区比对"

	if !online || exitTZID == "" {
		if processTZ != "" {
			tzVal += " · 进程 TZ=" + processTZ
			tzSev = "ok"
			tzDet = "Claude Code 已启用进程级 TZ 对齐，未改动系统全局时区"
		}
		return Reading{ID: "tz", Title: "时区对齐", Category: "local", Value: tzVal, Detail: tzDet, Severity: tzSev}
	}

	exitLoc, exitErr := time.LoadLocation(exitTZID)
	if exitErr != nil {
		if processTZ != "" {
			return Reading{ID: "tz", Title: "时区对齐", Category: "local", Value: tzVal + " · 进程 TZ=" + processTZ, Detail: "已配置进程级 TZ=" + processTZ, Severity: "ok"}
		}
		return Reading{ID: "tz", Title: "时区对齐", Category: "local", Value: tzVal, Detail: "出口时区 " + exitTZID, Severity: "neutral"}
	}

	_, exitOff := now.In(exitLoc).Zone()
	if processTZ != "" {
		if procLoc, err := time.LoadLocation(processTZ); err == nil {
			_, procOff := now.In(procLoc).Zone()
			if processTZ == exitTZID || procOff == exitOff {
				return Reading{
					ID: "tz", Title: "时区对齐", Category: "local",
					Value:    fmt.Sprintf("%s · 进程已对齐 %s", tzName, processTZ),
					Detail:   fmt.Sprintf("Claude Code 已启用进程级 TZ=%s（与出口 %s 一致，未改动 Windows 全局时区）", processTZ, exitTZID),
					Severity: "ok",
				}
			}
		}
	}

	if exitOff == tzOff {
		return Reading{
			ID: "tz", Title: "时区对齐", Category: "local",
			Value:    tzVal,
			Detail:   "UTC 偏移与出口 " + exitTZID + " 一致（0 小时差）",
			Severity: "ok",
		}
	}

	diff := float64(tzOff-exitOff) / 3600.0
	if diff < 0 {
		diff = -diff
	}
	diffStr := fmt.Sprintf("%.1f 小时", diff)
	if diff == float64(int(diff)) {
		diffStr = fmt.Sprintf("%d 小时", int(diff))
	}
	return Reading{
		ID: "tz", Title: "时区对齐", Category: "local",
		Value:    tzVal,
		Detail:   fmt.Sprintf("与出口 %s 相差 %s（开启守卫并勾选「进程 TZ/LANG」即可无侵入对齐）", exitTZID, diffStr),
		Severity: "caution",
	}
}

func Capture(ctx context.Context, online bool, proxyPort int, proto proxy.UpstreamProtocol, routeLabel string, history *ExitHistoryStore, home string) Snapshot {
	now := time.Now()
	sysProxy := sysenv.ReadSystemProxy()
	platInfo := sysenv.ReadPlatformInfo()
	audit := InspectClaudeAudit(home)

	if routeLabel == "" {
		if proxyPort > 0 {
			routeLabel = fmt.Sprintf("保护代理 127.0.0.1:%d", proxyPort)
		} else if sysProxy.Enabled && sysProxy.ProxyURL != "" {
			routeLabel = fmt.Sprintf("系统代理 %s", sysProxy.ProxyURL)
		} else {
			routeLabel = "系统网络路径（直连 / TUN）"
		}
	}

	var geo MultiSourceGeo
	var apiCode, webCode int
	var apiMs, webMs int64
	var webCFChallenge bool
	var apiErr, webErr error
	var dualStack DualStackReport
	var dnsRep DNSProbeReport
	var rep *reputation.Report

	if online {
		var wg sync.WaitGroup
		wg.Add(5)
		go func() { defer wg.Done(); geo = ProbeMultiSourceGeo(proxyPort, proto) }()
		go func() { defer wg.Done(); apiCode, apiMs, apiErr = ProbeClaudeAPI(proxyPort, proto) }()
		go func() { defer wg.Done(); webCode, webMs, webCFChallenge, webErr = ProbeClaudeWeb(proxyPort, proto) }()
		go func() { defer wg.Done(); dualStack = ProbeDualStack(proxyPort, proto) }()
		go func() { defer wg.Done(); dnsRep = ProbeDNSLeak(ctx, proxyPort, proto, now) }()
		wg.Wait()

		if geo.PrimaryIP != "" {
			asnMeta := ""
			if geo.ASN > 0 {
				asnMeta = fmt.Sprintf("AS%d %s", geo.ASN, geo.Org)
			}
			dohClient := proxy.MakeHTTPClient(proxyPort, proto, 4*time.Second)
			rep = reputation.ProbeWithClient(ctx, geo.PrimaryIP, geo.NetworkKind == "hosting", strings.TrimSpace(asnMeta), dohClient)
		}
	}

	var drift ExitDriftSummary
	if online && geo.PrimaryIP != "" && history != nil {
		drift = history.Record(ExitSample{
			CapturedAt: now, IP: geo.PrimaryIP, CountryCode: geo.PrimaryCountry,
			ASN: geo.ASN, Org: geo.Org, NetworkKind: geo.NetworkKind, ProbePath: routeLabel,
		})
	} else if history != nil {
		drift = history.Summary()
	}

	var readings []Reading

	// --- Group 1: egress (8 items) ---
	// 1. Egress Region
	if !online {
		readings = append(readings, Reading{ID: "egress", Title: "公网出口与地区合规", Category: "egress", Value: "待联网检测", Severity: "pending"})
	} else if geo.PrimaryIP == "" {
		readings = append(readings, Reading{ID: "egress", Title: "公网出口与地区合规", Category: "egress", Value: "无法确认", Detail: "GeoIP 来源均未返回有效出口 IP，请确认代理客户端运行正常或切换上方探测路径", Severity: "unconfirmed"})
	} else {
		sup := regions.Support(geo.PrimaryCountry)
		sev := "ok"
		var parts []string
		if loc := strings.TrimSpace(geo.PrimaryRegion + " " + geo.PrimaryCity); loc != "" {
			parts = append(parts, loc)
		}
		if geo.Colo != "" {
			parts = append(parts, "CF 边缘 "+geo.Colo)
		}
		if sup == regions.Supported {
			parts = append(parts, "位于 Anthropic 官方 185 国支持清单")
		} else if sup == regions.Unsupported {
			sev = "danger"
			parts = append(parts, "不在 Anthropic 官方支持清单内，请立即切换节点")
		} else {
			sev = "caution"
			parts = append(parts, "未能识别归属国家代码")
		}
		readings = append(readings, Reading{
			ID: "egress", Title: "公网出口与地区合规", Category: "egress",
			Value:  fmt.Sprintf("%s · %s", geo.PrimaryIP, regions.DisplayName(geo.PrimaryCountry)),
			Detail: strings.Join(parts, " · "), Severity: sev,
		})
	}

	// 2. Claude API
	apiReading := buildAPIReading(online, apiCode, apiMs, apiErr)
	readings = append(readings, apiReading)

	// 3. Claude Web
	egressSupported := regions.Support(geo.PrimaryCountry) == regions.Supported
	readings = append(readings, buildWebReading(online, webCode, webMs, webCFChallenge, egressSupported, apiReading.Severity == "ok", webErr))

	// 4. Multi-source Geo Consensus
	if !online {
		readings = append(readings, Reading{ID: "consensus", Title: "多源 GeoIP 交叉核验", Category: "egress", Value: "待联网检测", Severity: "pending"})
	} else {
		var srcLabels []string
		for _, s := range geo.Sources {
			if s.CountryCode != "" {
				srcLabels = append(srcLabels, s.Source+": "+s.CountryCode)
			} else {
				srcLabels = append(srcLabels, s.Source+": 失败")
			}
		}
		srcDetail := strings.Join(srcLabels, " · ")
		if geo.Split {
			readings = append(readings, Reading{ID: "consensus", Title: "多源 GeoIP 交叉核验", Category: "egress", Value: "分流冲突 · " + strings.Join(geo.SplitCountries, " ≠ "), Detail: "不同站点看到不同国家（" + srcDetail + "），请检查分流规则", Severity: "danger"})
		} else if geo.AgreeCount >= 2 {
			sev := "ok"
			if regions.Support(geo.PrimaryCountry) == regions.Unsupported {
				sev = "danger"
			}
			readings = append(readings, Reading{ID: "consensus", Title: "多源 GeoIP 交叉核验", Category: "egress", Value: fmt.Sprintf("%d/3 源一致 · %s", geo.AgreeCount, regions.DisplayName(geo.PrimaryCountry)), Detail: srcDetail, Severity: sev})
		} else if geo.AgreeCount == 1 {
			readings = append(readings, Reading{ID: "consensus", Title: "多源 GeoIP 交叉核验", Category: "egress", Value: "仅 1 源返回 · " + regions.DisplayName(geo.PrimaryCountry), Detail: srcDetail, Severity: "caution"})
		} else {
			readings = append(readings, Reading{ID: "consensus", Title: "多源 GeoIP 交叉核验", Category: "egress", Value: "无法确认", Detail: srcDetail, Severity: "unconfirmed"})
		}
	}

	// 5. Exit Quality (ASN / Residential vs Hosting)
	readings = append(readings, buildExitQualityReading(online, geo))

	// 6. IP Reputation
	if !online {
		readings = append(readings, Reading{ID: "reputation", Title: "IP 纯净度与黑名单", Category: "egress", Value: "待联网检测", Severity: "pending"})
	} else if rep != nil {
		readings = append(readings, Reading{ID: "reputation", Title: "IP 纯净度与黑名单", Category: "egress", Value: rep.Headline, Detail: rep.Detail, Severity: rep.Severity})
	} else {
		readings = append(readings, Reading{ID: "reputation", Title: "IP 纯净度与黑名单", Category: "egress", Value: "无法确认", Detail: "未获得可用于黑名单查询的公网 IPv4 地址", Severity: "unconfirmed"})
	}

	// 7. IPv6 Dual-Stack Leak
	readings = append(readings, buildIPv6Reading(online, dualStack, geo))

	// 8. 48h Exit Drift
	if drift.SampleCount == 0 {
		readings = append(readings, Reading{ID: "drift", Title: "48h 出口稳定性", Category: "egress", Value: "暂无 48h 联网采样记录", Detail: "执行联网检测后自动追踪出口 IP 与跨国跳变", Severity: "pending"})
	} else if drift.CountryChanges >= 2 || drift.GuardedCountryChanges > 0 {
		readings = append(readings, Reading{ID: "drift", Title: "48h 出口稳定性", Category: "egress", Value: fmt.Sprintf("跨国跳变 %d 次 · %d 个 IP", drift.CountryChanges, drift.UniqueIPCount), Detail: "涉及地区：" + strings.Join(drift.Countries, " → "), Severity: "danger"})
	} else if drift.CountryChanges == 1 {
		readings = append(readings, Reading{ID: "drift", Title: "48h 出口稳定性", Category: "egress", Value: fmt.Sprintf("历史 1 次跨国切换 · %d 个 IP", drift.UniqueIPCount), Detail: "涉及地区：" + strings.Join(drift.Countries, " → ") + "（若是开代理前旧记录，清空历史即可）", Severity: "caution"})
	} else if drift.IPChanges > 0 {
		readings = append(readings, Reading{ID: "drift", Title: "48h 出口稳定性", Category: "egress", Value: fmt.Sprintf("同地区换 IP %d 次 · %d 个 IP", drift.IPChanges, drift.UniqueIPCount), Detail: fmt.Sprintf("48h 采样 %d 次，建议为 Claude 固定单一节点", drift.SampleCount), Severity: "caution"})
	} else {
		readings = append(readings, Reading{ID: "drift", Title: "48h 出口稳定性", Category: "egress", Value: "出口稳定 · 无漂移", Detail: fmt.Sprintf("48h 采样 %d 次始终保持单一地区", drift.SampleCount), Severity: "ok"})
	}

	// --- Group 2: network (4 items) ---
	// 9. DNS Leak
	readings = append(readings, buildDNSReading(online, dnsRep, geo, proxyPort > 0 || sysProxy.Enabled))

	// 10. TUN / Fake-IP
	if !online {
		readings = append(readings, Reading{ID: "tun", Title: "TUN / Fake-IP 接管", Category: "network", Value: "待联网检测", Severity: "pending"})
	} else if IsFakeIP(dnsRep.FakeIPAddress) {
		readings = append(readings, Reading{ID: "tun", Title: "TUN / Fake-IP 接管", Category: "network", Value: "已接管 · Fake-IP " + dnsRep.FakeIPAddress, Detail: "命中 198.18.0.0/15，系统级 TUN 透明接管生效中", Severity: "ok"})
	} else if probeTimedOut(dnsRep.FakeIPErr) {
		readings = append(readings, Reading{ID: "tun", Title: "TUN / Fake-IP 接管", Category: "network", Value: "无法确认", Detail: "Fake-IP 查询超时", Severity: "unconfirmed"})
	} else if dnsRep.FakeIPAddress != "" {
		readings = append(readings, Reading{ID: "tun", Title: "TUN / Fake-IP 接管", Category: "network", Value: "常规解析 · " + dnsRep.FakeIPAddress, Detail: "未启用 Fake-IP TUN，请确认浏览器与 Claude Desktop 已走系统代理或工作台守卫", Severity: "neutral"})
	} else {
		readings = append(readings, Reading{ID: "tun", Title: "TUN / Fake-IP 接管", Category: "network", Value: "未检测到 Fake-IP", Detail: "常规系统代理或仅代理 Claude Code 模式下属正常", Severity: "neutral"})
	}

	// 11. Windows System Proxy
	if sysProxy.Enabled && sysProxy.ProxyURL != "" {
		det := sysProxy.Source
		if sysProxy.Override != "" {
			det += " · 绕过规则已配置"
		}
		readings = append(readings, Reading{ID: "sysProxy", Title: "系统全局代理", Category: "network", Value: sysProxy.ProxyURL, Detail: det, Severity: "ok"})
	} else if sysProxy.AutoConfigURL != "" {
		readings = append(readings, Reading{ID: "sysProxy", Title: "系统全局代理", Category: "network", Value: "PAC 自动配置已启用", Detail: sysProxy.AutoConfigURL, Severity: "neutral"})
	} else {
		readings = append(readings, Reading{ID: "sysProxy", Title: "系统全局代理", Category: "network", Value: "未启用系统全局代理", Detail: "如果使用 TUN 模式或单独为 Claude Code 配代理属正常", Severity: "neutral"})
	}

	// 12. System DNS Servers
	if len(platInfo.SystemDNS) > 0 {
		shown := platInfo.SystemDNS
		if len(shown) > 4 {
			shown = shown[:4]
		}
		readings = append(readings, Reading{ID: "sysDNS", Title: "系统 DNS 服务器", Category: "network", Value: strings.Join(shown, " · "), Detail: fmt.Sprintf("活动网卡共检测到 %d 个 DNS 地址", len(platInfo.SystemDNS)), Severity: "neutral"})
	} else {
		readings = append(readings, Reading{ID: "sysDNS", Title: "系统 DNS 服务器", Category: "network", Value: "未读取到活动网卡 DNS", Severity: "neutral"})
	}

	// --- Group 3: claude (4 items) ---
	// 13. Claude Code CLI
	if audit.CLIPath != "" {
		val := "已安装"
		if audit.CLIVersion != "" {
			val += " · " + audit.CLIVersion
		}
		readings = append(readings, Reading{ID: "cli", Title: "Claude Code CLI", Category: "claude", Value: val, Detail: audit.CLIPath, Severity: "ok"})
	} else {
		readings = append(readings, Reading{ID: "cli", Title: "Claude Code CLI", Category: "claude", Value: "未检测到 claude 命令", Detail: "已扫描 PATH、%APPDATA%\\npm、~/.local/bin、Scoop、Volta、Bun", Severity: "neutral"})
	}

	// 14. Claude Code Proxy Config (full audit)
	readings = append(readings, buildClaudeProxyConfigReading(audit))

	// 15. Config & Environment Conflicts
	readings = append(readings, buildConfigConflictsReading(audit))

	// 16. Claude Desktop
	if audit.DesktopFound {
		runState := "未运行"
		det := audit.DesktopPath
		if audit.DesktopRunning {
			runState = "运行中"
			det = audit.DesktopPath + " · 注意：Claude Desktop 不读取 ~/.claude/settings.json，建议在工作台对齐启动"
		}
		val := "已安装（" + runState + "）"
		if audit.DesktopVersion != "" {
			val = "已安装 · " + audit.DesktopVersion + "（" + runState + "）"
		}
		readings = append(readings, Reading{ID: "desktop", Title: "Claude Desktop", Category: "claude", Value: val, Detail: det, Severity: "ok"})
	} else {
		readings = append(readings, Reading{ID: "desktop", Title: "Claude Desktop", Category: "claude", Value: "未检测到安装", Detail: "已扫描 %LOCALAPPDATA%\\AnthropicClaude 及 WindowsApps", Severity: "neutral"})
	}

	// --- Group 4: local (4 items) ---
	// 17. TimeZone Alignment
	readings = append(readings, buildTimeZoneReading(now, online, geo.PrimaryTZ, audit.ProcessTZ))

	// 18. Language
	langVal := platInfo.Language
	if langVal == "" {
		langVal = "未知"
	}
	readings = append(readings, Reading{ID: "lang", Title: "系统语言", Category: "local", Value: langVal, Severity: "neutral"})

	// 19. Locale
	locVal := platInfo.Locale
	if locVal == "" {
		locVal = "未知"
	}
	readings = append(readings, Reading{ID: "locale", Title: "地区格式", Category: "local", Value: locVal, Severity: "neutral"})

	// 20. OS Version
	osVal := fmt.Sprintf("%s (%s)", platInfo.OSName, runtime.GOARCH)
	if platInfo.OSVersion != "" {
		osVal = fmt.Sprintf("%s · %s (%s)", platInfo.OSName, platInfo.OSVersion, runtime.GOARCH)
	}
	readings = append(readings, Reading{ID: "os", Title: "操作系统", Category: "local", Value: osVal, Severity: "neutral"})

	verdict := buildVerdict(online, routeLabel, readings)
	return Snapshot{
		CapturedAt:          now,
		Online:              online,
		ProbeRoute:          routeLabel,
		ObservedExitIP:      geo.PrimaryIP,
		ObservedExitCountry: geo.PrimaryCountry,
		ObservedExitTZ:      geo.PrimaryTZ,
		Readings:            readings,
		Verdict:             verdict,
	}
}

func buildClaudeProxyConfigReading(audit ClaudeAuditReport) Reading {
	r := Reading{ID: "cfg", Title: "Claude Code 代理配置", Category: "claude"}
	if audit.SettingsParseError {
		r.Value = "settings.json 格式损坏"
		r.Severity = "danger"
		r.Detail = filepath.Join(audit.ConfigDir, "settings.json") + " 不是合法 JSON，Claude Code 可能无法读取代理"
		return r
	}
	if len(audit.DeadLocalPorts) > 0 {
		ports := make([]string, len(audit.DeadLocalPorts))
		for i, p := range audit.DeadLocalPorts {
			ports[i] = strconv.Itoa(p)
		}
		r.Value = "检测到死代理端口：127.0.0.1:" + strings.Join(ports, ", ")
		r.Severity = "danger"
		r.Detail = "settings.json 指向的本机端口当前未监听，请启动代理客户端或恢复设置"
		return r
	}
	if len(audit.DangerousNoProxy) > 0 {
		r.Value = "NO_PROXY 误放行风险：" + strings.Join(audit.DangerousNoProxy, ", ")
		r.Severity = "danger"
		r.Detail = "settings.json 的 NO_PROXY 会导致 Anthropic/Claude 域名绕过代理直连"
		return r
	}
	if audit.ProxyMismatch {
		var pairs []string
		for k, v := range audit.ConfiguredProxies {
			pairs = append(pairs, k+"="+v)
		}
		sort.Strings(pairs)
		r.Value = "代理键指向不一致"
		r.Severity = "caution"
		r.Detail = strings.Join(pairs, " · ")
		return r
	}
	sample := audit.ConfiguredProxies["HTTPS_PROXY"]
	if sample == "" {
		sample = audit.ConfiguredProxies["https_proxy"]
	}
	if sample == "" {
		for _, v := range audit.ConfiguredProxies {
			sample = v
			break
		}
	}
	if sample != "" {
		extras := []string{fmt.Sprintf("共 %d 个代理键（%s）", len(audit.ConfiguredProxies), filepath.Join(audit.ConfigDir, "settings.json"))}
		if audit.ProcessTZ != "" {
			extras = append(extras, "进程 TZ="+audit.ProcessTZ)
		}
		if audit.ProcessLang != "" {
			extras = append(extras, "LANG="+audit.ProcessLang)
		}
		if audit.CustomBaseURLPresent {
			extras = append(extras, "含自定义 ANTHROPIC_BASE_URL")
		}
		r.Value = "已配置 · " + sample
		r.Severity = "ok"
		r.Detail = strings.Join(extras, " · ")
		return r
	}
	r.Value = "未配置独立代理"
	r.Severity = "neutral"
	if audit.CustomBaseURLPresent {
		r.Detail = "已配置自定义 ANTHROPIC_BASE_URL，未配置代理"
	} else {
		r.Detail = "未在 settings.json 中配置代理，依赖系统代理 / TUN 或环境变量"
	}
	return r
}

func buildConfigConflictsReading(audit ClaudeAuditReport) Reading {
	r := Reading{ID: "conflicts", Title: "配置覆盖与环境变量冲突", Category: "claude"}
	var issues []string
	if len(audit.LocalSettingsOverrides) > 0 {
		issues = append(issues, "settings.local.json 覆盖："+strings.Join(audit.LocalSettingsOverrides, ", "))
	}
	if len(audit.RegistryOverrides) > 0 {
		var keys []string
		for _, ov := range audit.RegistryOverrides {
			scopeLabel := "用户环境变量"
			if ov.Scope == "machineRegistry" {
				scopeLabel = "系统环境变量"
			}
			keys = append(keys, fmt.Sprintf("%s(%s)", ov.Key, scopeLabel))
		}
		issues = append(issues, "Windows 持久环境变量："+strings.Join(keys, "、"))
	}
	if len(audit.ShellOverrides) > 0 {
		var items []string
		for i, sh := range audit.ShellOverrides {
			if i >= 4 {
				break
			}
			items = append(items, fmt.Sprintf("%s:%d (%s)", sh.File, sh.Line, sh.Key))
		}
		issues = append(issues, "PowerShell / Shell 配置文件："+strings.Join(items, "、"))
	}
	if len(audit.ProcessEnvOverrides) > 0 {
		issues = append(issues, "当前进程继承："+strings.Join(audit.ProcessEnvOverrides, ", "))
	}
	if len(issues) == 0 {
		r.Value = "未发现覆盖冲突"
		r.Severity = "ok"
		r.Detail = "settings.local.json、Windows 环境变量及 PowerShell 配置未导出冲突代理"
		return r
	}
	r.Value = fmt.Sprintf("发现 %d 类潜在覆盖项", len(issues))
	r.Severity = "caution"
	r.Detail = strings.Join(issues, "；")
	return r
}

func buildVerdict(online bool, routeLabel string, readings []Reading) Verdict {
	v := Verdict{}
	for _, r := range readings {
		switch r.Severity {
		case "ok":
			v.OKCount++
		case "caution":
			v.CautionCount++
		case "danger":
			v.DangerCount++
			v.Actions = append(v.Actions, RecommendedAction{ID: r.ID, Severity: "danger", Title: r.Title + " 异常", Guidance: r.Detail})
		case "pending":
			v.PendingCount++
		case "unconfirmed":
			v.UnconfirmedCount++
		}
	}
	for _, r := range readings {
		if r.Severity == "unconfirmed" {
			detail := r.Detail
			if detail == "" {
				detail = r.Value
			}
			v.Actions = append(v.Actions, RecommendedAction{ID: r.ID, Severity: "unconfirmed", Title: r.Title + "（无法确认）", Guidance: detail})
		}
	}
	for _, r := range readings {
		if r.Severity == "caution" {
			v.Actions = append(v.Actions, RecommendedAction{ID: r.ID, Severity: "caution", Title: r.Title + "（按需关注）", Guidance: r.Detail})
		}
	}
	switch {
	case !online:
		if v.DangerCount > 0 {
			v.Level = "risk"
			v.Headline = fmt.Sprintf("本机配置发现 %d 项高风险问题", v.DangerCount)
		} else {
			v.Level = "offlineOnly"
			v.Headline = "已完成本机与配置体检（待执行联网检测）"
		}
	case v.DangerCount > 0:
		v.Level = "risk"
		v.Headline = fmt.Sprintf("发现 %d 项高风险问题，暂不建议直接登录 Claude", v.DangerCount)
	case v.UnconfirmedCount > 0:
		v.Level = "caution"
		v.Headline = "部分联网检测无法确认"
	case v.CautionCount > 0:
		v.Level = "caution"
		v.Headline = fmt.Sprintf("出口核心合规，但有 %d 项建议关注", v.CautionCount)
	default:
		v.Level = "healthy"
		v.Headline = "环境合规，各项实测均已通过"
	}
	coverage := ""
	if v.UnconfirmedCount > 0 {
		coverage = fmt.Sprintf(" · 无法确认 %d 项", v.UnconfirmedCount)
	}
	v.Summary = fmt.Sprintf("通过 %d 项 · 高危 %d 项 · 注意 %d 项%s（路径：%s）", v.OKCount, v.DangerCount, v.CautionCount, coverage, routeLabel)
	return v
}

// IssueSummary shares the macOS check names. Only these fixed identifiers and
// statuses belong in public reports, never free text from the scan.
func (s Snapshot) IssueSummary(version string) string {
	names := map[string]string{
		"api": "api", "claudeWeb": "claudeWeb", "egress": "egressRegion",
		"consensus": "geoConsensus", "exitQuality": "exitQuality",
		"reputation": "ipReputation", "ipv6": "ipv6Leak", "drift": "exitDrift",
		"dns": "dnsLeak", "tun": "tunCapture", "sysProxy": "proxy", "sysDNS": "dns",
		"cli": "claudeCLI", "cfg": "claudeProxyConfig", "conflicts": "configConflicts",
		"desktop": "desktop", "tz": "timeZone", "lang": "language",
		"locale": "locale", "os": "system",
	}
	groups := make(map[string][]string)
	for _, reading := range s.Readings {
		if name, known := names[reading.ID]; known {
			groups[reading.Severity] = append(groups[reading.Severity], name)
		}
	}
	mode := "local"
	if s.Online {
		mode = "online"
	}
	lines := []string{fmt.Sprintf("claude-env-check v%s | Windows | %s", version, mode)}
	for _, status := range []string{"danger", "caution", "unconfirmed", "pending", "ok", "neutral"} {
		if checks := groups[status]; len(checks) > 0 {
			sort.Strings(checks)
			lines = append(lines, status+": "+strings.Join(checks, ", "))
		}
	}
	return strings.Join(lines, "\n")
}

// MarkdownReport generates the detailed report for local troubleshooting.
func (s Snapshot) MarkdownReport(version string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Claude 环境体检报告 (v%s · Windows)\n\n", version)
	mode := "仅本机检查"
	if s.Online {
		mode = "联网实测"
	}
	fmt.Fprintf(&b, "- 采样时间：%s\n", s.CapturedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- 检测模式：%s（%s）\n", mode, s.ProbeRoute)
	fmt.Fprintf(&b, "- 综合结论：**%s** — %s\n\n", s.Verdict.Headline, s.Verdict.Summary)

	if len(s.Verdict.Actions) > 0 {
		b.WriteString("## 建议处理项\n")
		for _, a := range s.Verdict.Actions {
			tag := "[注意]"
			if a.Severity == "danger" {
				tag = "[高风险]"
			} else if a.Severity == "unconfirmed" {
				tag = "[无法确认]"
			}
			fmt.Fprintf(&b, "- %s **%s**：%s\n", tag, a.Title, a.Guidance)
		}
		b.WriteString("\n")
	}

	groupOrder := []struct {
		key   string
		title string
	}{
		{"egress", "联网与出口合规"},
		{"network", "DNS 与代理链路"},
		{"claude", "Claude 客户端与配置审计"},
		{"local", "本机区域环境"},
	}
	for _, g := range groupOrder {
		fmt.Fprintf(&b, "## %s\n", g.title)
		for _, r := range s.Readings {
			if r.Category != g.key {
				continue
			}
			icon := "⚪"
			switch r.Severity {
			case "ok":
				icon = "🟢"
			case "caution":
				icon = "🟡"
			case "danger":
				icon = "🔴"
			case "unconfirmed":
				icon = "❔"
			case "pending":
				icon = "⏳"
			}
			if r.Detail != "" {
				fmt.Fprintf(&b, "- %s **%s**：`%s`（%s）\n", icon, r.Title, r.Value, r.Detail)
			} else {
				fmt.Fprintf(&b, "- %s **%s**：`%s`\n", icon, r.Title, r.Value)
			}
		}
		b.WriteString("\n")
	}
	b.WriteString("> 完整报告可能包含 IP 地址、本机路径和网络配置。公开反馈请使用「复制 Issue 摘要」。\n")
	return b.String()
}
