package demo

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/jmjlabs/net-dns-forwarder/internal/cache"
	"github.com/jmjlabs/net-dns-forwarder/internal/dnswire"
	"github.com/jmjlabs/net-dns-forwarder/internal/forwarder"
)

// Request specifies a forwarder query, virtual-clock jump, or policy toggle.
type Request struct {
	Action       string `json:"action"`
	Domain       string `json:"domain"`
	QType        string `json:"qtype"`
	BlocklistCSV string `json:"blocklist_csv"`
	SinkholeMode string `json:"sinkhole_mode"`
	AdvanceSec   int    `json:"advance_sec"`
	FailPrimary  bool   `json:"fail_primary"`
}

// Response exposes resolution source, remaining TTLs, wire packet hex, and forwarder telemetry.
type Response struct {
	Source       string            `json:"source"`
	NowOffsetSec int64             `json:"now_offset_sec"`
	Message      dnswire.Message   `json:"message"`
	WireReplyHex string            `json:"wire_reply_hex"`
	TraceSummary string            `json:"trace_summary"`
	Metrics      forwarder.Metrics `json:"metrics"`
	Error        string            `json:"error,omitempty"`
}

// Engine holds a stateful TTL-decaying DNS cache and virtual upstream pool.
type Engine struct {
	mu          sync.Mutex
	epoch       time.Time
	now         time.Time
	dnsCache    *cache.Cache
	failPrimary bool
	cumulative  forwarder.Metrics
}

// NewEngine creates an interactive caching DNS forwarder and sinkhole simulator.
func NewEngine() *Engine {
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	e := &Engine{
		epoch: t0,
		now:   t0,
	}
	e.dnsCache = cache.New(256, 60*time.Second, func() time.Time {
		return e.now
	})
	return e
}

// DispatchJSON parses WebAssembly JSON commands.
func (e *Engine) DispatchJSON(raw string) string {
	var req Request
	_ = json.Unmarshal([]byte(raw), &req)
	res := e.Execute(req)
	out, _ := json.Marshal(res)
	return string(out)
}

// Execute advances virtual time, flushes cache, or evaluates a query through forwarder.Server.
func (e *Engine) Execute(req Request) Response {
	e.mu.Lock()
	defer e.mu.Unlock()

	if req.Action == "flush" {
		e.dnsCache.Flush()
		e.cumulative.CachedEntries = 0
		return Response{
			Source:       "CACHE_FLUSHED",
			NowOffsetSec: int64(e.now.Sub(e.epoch).Seconds()),
			TraceSummary: "[cache] flushed all retained DNS resource records",
			Metrics:      e.cumulative,
		}
	}

	if req.AdvanceSec > 0 {
		e.now = e.now.Add(time.Duration(req.AdvanceSec) * time.Second)
	}
	e.failPrimary = req.FailPrimary

	var blocked []string
	for _, b := range strings.Split(req.BlocklistCSV, ",") {
		if t := strings.TrimSpace(b); t != "" {
			blocked = append(blocked, t)
		}
	}

	sinkMode := forwarder.SinkholeNXDomain
	if strings.EqualFold(strings.TrimSpace(req.SinkholeMode), "zero-ip") {
		sinkMode = forwarder.SinkholeZeroIP
	}

	usedUpstream := ""
	srv, _ := forwarder.New(forwarder.Config{
		Upstreams:      []string{"1.1.1.1:53", "8.8.8.8:53"},
		BlockedDomains: blocked,
		Sinkhole:       sinkMode,
		LocalHosts: map[string]net.IP{
			"vault.internal.jmjlabs": net.ParseIP("10.24.0.10"),
			"redis.internal.jmjlabs": net.ParseIP("10.24.0.63"),
		},
		Cache: e.dnsCache,
		UpstreamFn: func(ctx context.Context, upstream string, q dnswire.Message) (dnswire.Message, error) {
			if upstream == "1.1.1.1:53" && e.failPrimary {
				return dnswire.Message{}, errors.New("primary upstream 1.1.1.1:53 timed out")
			}
			usedUpstream = upstream
			return synthesizeUpstreamReply(q), nil
		},
	})

	qt, err := dnswire.ParseType(req.QType)
	if err != nil {
		return Response{Error: err.Error(), Metrics: e.cumulative}
	}
	domain := strings.TrimSpace(req.Domain)
	if domain == "" {
		domain = "api.jmjlabs.io"
	}

	query := dnswire.Message{
		Header:    dnswire.Header{ID: 0x2026, RD: true, QDCount: 1},
		Questions: []dnswire.Question{{Name: domain, Type: qt, Class: dnswire.ClassIN}},
	}

	reply, source := srv.HandleQuery(context.Background(), query)
	wireReply, _ := reply.Marshal()

	delta := srv.Snapshot()
	e.cumulative.QueriesTotal += delta.QueriesTotal
	e.cumulative.CacheHits += delta.CacheHits
	e.cumulative.CacheMisses += delta.CacheMisses
	e.cumulative.BlockedQueries += delta.BlockedQueries
	e.cumulative.LocalOverrides += delta.LocalOverrides
	e.cumulative.UpstreamQueries += delta.UpstreamQueries
	e.cumulative.UpstreamErrors += delta.UpstreamErrors
	e.cumulative.CachedEntries = e.dnsCache.Len()

	var summary strings.Builder
	fmt.Fprintf(&summary, ";; Resolution Path : %s (t=+%ds)\n", source, int64(e.now.Sub(e.epoch).Seconds()))
	if usedUpstream != "" {
		if e.failPrimary {
			fmt.Fprintf(&summary, ";; Upstream Route  : 1.1.1.1:53 FAILED -> failover to %s\n", usedUpstream)
		} else {
			fmt.Fprintf(&summary, ";; Upstream Route  : %s\n", usedUpstream)
		}
	}
	fmt.Fprintf(&summary, ";; Header          : ID=0x%04x QR=%v RA=%v RCODE=%d ANCOUNT=%d\n\n",
		reply.Header.ID, reply.Header.QR, reply.Header.RA, reply.Header.Rcode, len(reply.Answers))

	for _, ans := range reply.Answers {
		fmt.Fprintf(&summary, "%s.\t%d\tIN\t%s\t%s\n",
			ans.Name, ans.TTL, dnswire.TypeToString(ans.Type), ans.DisplayValue())
	}
	if len(reply.Answers) == 0 && reply.Header.Rcode == dnswire.RcodeNXDomain {
		fmt.Fprintf(&summary, ";; NXDOMAIN (non-existent or sinkholed domain)\n")
	}

	return Response{
		Source:       source,
		NowOffsetSec: int64(e.now.Sub(e.epoch).Seconds()),
		Message:      reply,
		WireReplyHex: hex.EncodeToString(wireReply),
		TraceSummary: strings.TrimSpace(summary.String()),
		Metrics:      e.cumulative,
	}
}

func synthesizeUpstreamReply(q dnswire.Message) dnswire.Message {
	qn := dnswire.NormalizeName(q.Questions[0].Name)
	qt := q.Questions[0].Type
	resp := dnswire.Message{
		Header:    dnswire.Header{ID: q.Header.ID, QR: true, RA: true},
		Questions: q.Questions,
	}

	if strings.HasPrefix(qn, "nx.") {
		resp.Header.Rcode = dnswire.RcodeNXDomain
		return resp
	}

	switch qt {
	case dnswire.TypeAAAA:
		resp.Answers = []dnswire.ResourceRecord{
			{Name: qn, Type: dnswire.TypeAAAA, Class: dnswire.ClassIN, TTL: 180, IP: net.ParseIP("2606:4700:4700::1111")},
		}
	case dnswire.TypeTXT:
		resp.Answers = []dnswire.ResourceRecord{
			{Name: qn, Type: dnswire.TypeTXT, Class: dnswire.ClassIN, TTL: 120, Txt: "v=spf1 include:_spf.jmjlabs.io ~all"},
		}
	case dnswire.TypeMX:
		resp.Answers = []dnswire.ResourceRecord{
			{Name: qn, Type: dnswire.TypeMX, Class: dnswire.ClassIN, TTL: 300, Preference: 10, Target: "mx1.jmjlabs.io"},
		}
	default:
		resp.Answers = []dnswire.ResourceRecord{
			{Name: qn, Type: dnswire.TypeA, Class: dnswire.ClassIN, TTL: 120, IP: net.ParseIP("185.199.108.153")},
		}
	}
	return resp
}

// RunCLI executes a scripted caching, TTL-decay, sinkholing, split-horizon, and upstream failover walkthrough.
func RunCLI(w io.Writer) error {
	eng := NewEngine()
	_, _ = fmt.Fprintln(w, "=== net-dns-forwarder Caching DNS Proxy, TTL Decay & Sinkhole Demonstration ===")

	r1 := eng.Execute(Request{Domain: "api.jmjlabs.io", QType: "A", BlocklistCSV: "ads.tracker.net", FailPrimary: true})
	_, _ = fmt.Fprintf(w, "\n--- 1. Upstream Miss + Primary Failover (1.1.1.1 -> 8.8.8.8, Initial TTL=120s) ---\n%s\n", r1.TraceSummary)

	r2 := eng.Execute(Request{Domain: "api.jmjlabs.io", QType: "A", AdvanceSec: 35})
	_, _ = fmt.Fprintf(w, "\n--- 2. Virtual Clock +35s -> LRU Cache Hit with Decayed TTL=85s ---\n%s\n", r2.TraceSummary)

	r3 := eng.Execute(Request{Domain: "beacon.ads.tracker.net", QType: "A", BlocklistCSV: "ads.tracker.net", SinkholeMode: "zero-ip"})
	_, _ = fmt.Fprintf(w, "\n--- 3. Ad/Telemetry Subdomain Sinkhole (0.0.0.0 Policy) ---\n%s\n", r3.TraceSummary)

	r4 := eng.Execute(Request{Domain: "vault.internal.jmjlabs", QType: "A"})
	_, _ = fmt.Fprintf(w, "\n--- 4. Split-Horizon Local Host Override (vault.internal.jmjlabs) ---\n%s\n", r4.TraceSummary)

	return nil
}
