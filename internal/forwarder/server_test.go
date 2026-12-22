package forwarder_test

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jmjlabs/net-dns-forwarder/internal/cache"
	"github.com/jmjlabs/net-dns-forwarder/internal/dnswire"
	"github.com/jmjlabs/net-dns-forwarder/internal/forwarder"
)

func TestCacheTTLDecaySinkholeFailoverAndCoalescing(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	clk := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}

	var primaryCalls atomic.Int32
	var secondaryCalls atomic.Int32

	dnsCache := cache.New(128, 30*time.Second, clk)
	srv, err := forwarder.New(forwarder.Config{
		Upstreams:      []string{"192.0.2.1:53", "192.0.2.2:53"},
		BlockedDomains: []string{"telemetry.ads.example"},
		Sinkhole:       forwarder.SinkholeZeroIP,
		LocalHosts: map[string]net.IP{
			"db.internal.local": net.ParseIP("10.10.0.42"),
		},
		Cache: dnsCache,
		UpstreamFn: func(ctx context.Context, upstream string, q dnswire.Message) (dnswire.Message, error) {
			if upstream == "192.0.2.1:53" {
				primaryCalls.Add(1)
				return dnswire.Message{}, errors.New("simulated primary upstream timeout")
			}
			secondaryCalls.Add(1)
			time.Sleep(25 * time.Millisecond)
			return dnswire.Message{
				Header:    dnswire.Header{ID: q.Header.ID, QR: true, RA: true},
				Questions: q.Questions,
				Answers: []dnswire.ResourceRecord{
					{Name: q.Questions[0].Name, Type: dnswire.TypeA, Class: dnswire.ClassIN, TTL: 120, IP: net.ParseIP("93.184.216.34")},
				},
			}, nil
		},
	})
	if err != nil {
		t.Fatalf("forwarder.New: %v", err)
	}

	// 1. Subdomain sinkhole returns 0.0.0.0
	blkResp, reason := srv.HandleQuery(context.Background(), dnswire.Message{
		Header:    dnswire.Header{ID: 0x01, RD: true},
		Questions: []dnswire.Question{{Name: "pixel.telemetry.ads.example", Type: dnswire.TypeA, Class: dnswire.ClassIN}},
	})
	if reason != "BLOCKED_ZERO_IP" || len(blkResp.Answers) != 1 || !blkResp.Answers[0].IP.Equal(net.IPv4zero) {
		t.Fatalf("expected 0.0.0.0 sinkhole, got reason=%s ans=%+v", reason, blkResp.Answers)
	}

	// 2. Split-horizon local override returns 10.10.0.42 without touching upstream
	locResp, locReason := srv.HandleQuery(context.Background(), dnswire.Message{
		Header:    dnswire.Header{ID: 0x02, RD: true},
		Questions: []dnswire.Question{{Name: "db.internal.local", Type: dnswire.TypeA, Class: dnswire.ClassIN}},
	})
	if locReason != "LOCAL_OVERRIDE" || !locResp.Answers[0].IP.Equal(net.ParseIP("10.10.0.42")) {
		t.Fatalf("expected local override 10.10.0.42, got %s %+v", locReason, locResp.Answers)
	}

	// 3. Fire 8 concurrent queries for api.jmjlabs.io: singleflight coalescing + failover should hit secondary once!
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id uint16) {
			defer wg.Done()
			r, _ := srv.HandleQuery(context.Background(), dnswire.Message{
				Header:    dnswire.Header{ID: id, RD: true},
				Questions: []dnswire.Question{{Name: "api.jmjlabs.io", Type: dnswire.TypeA, Class: dnswire.ClassIN}},
			})
			if r.Header.ID != id || len(r.Answers) != 1 {
				t.Errorf("unexpected coalesced response for id=%d: %+v", id, r)
			}
		}(uint16(100 + i))
	}
	wg.Wait()

	if secondaryCalls.Load() != 1 {
		t.Fatalf("expected singleflight coalescing to issue 1 secondary call, got %d", secondaryCalls.Load())
	}

	// 4. Advance virtual clock +45s and confirm cached record TTL decays from 120s -> 75s!
	advance(45 * time.Second)
	cachedResp, hitReason := srv.HandleQuery(context.Background(), dnswire.Message{
		Header:    dnswire.Header{ID: 0x55, RD: true},
		Questions: []dnswire.Question{{Name: "api.jmjlabs.io", Type: dnswire.TypeA, Class: dnswire.ClassIN}},
	})
	if hitReason != "CACHE_HIT" || cachedResp.Answers[0].TTL != 75 {
		t.Fatalf("expected CACHE_HIT with decayed TTL=75, got reason=%s ttl=%d", hitReason, cachedResp.Answers[0].TTL)
	}
}

func TestLiveUDPAndTCPWireSockets(t *testing.T) {
	srv, err := forwarder.New(forwarder.Config{
		UDPAddr: "127.0.0.1:0",
		TCPAddr: "127.0.0.1:0",
		LocalHosts: map[string]net.IP{
			"gateway.jmjlabs.local": net.ParseIP("172.16.0.1"),
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}()

	q := dnswire.Message{
		Header:    dnswire.Header{ID: 0x4321, RD: true},
		Questions: []dnswire.Question{{Name: "gateway.jmjlabs.local", Type: dnswire.TypeA, Class: dnswire.ClassIN}},
	}
	rawQ, _ := q.Marshal()

	// Test UDP listener
	uConn, err := net.DialTimeout("udp", srv.UDPAddr(), time.Second)
	if err != nil {
		t.Fatalf("UDP dial: %v", err)
	}
	defer uConn.Close()
	_, _ = uConn.Write(rawQ)
	uBuf := make([]byte, 512)
	_ = uConn.SetReadDeadline(time.Now().Add(time.Second))
	un, err := uConn.Read(uBuf)
	if err != nil {
		t.Fatalf("UDP read: %v", err)
	}
	uResp, err := dnswire.Parse(uBuf[:un])
	if err != nil || len(uResp.Answers) != 1 || !uResp.Answers[0].IP.Equal(net.ParseIP("172.16.0.1")) {
		t.Fatalf("unexpected UDP reply: %+v err=%v", uResp, err)
	}

	// Test TCP length-prefixed listener
	tConn, err := net.DialTimeout("tcp", srv.TCPAddr(), time.Second)
	if err != nil {
		t.Fatalf("TCP dial: %v", err)
	}
	defer tConn.Close()
	frame := make([]byte, 2+len(rawQ))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(rawQ)))
	copy(frame[2:], rawQ)
	_, _ = tConn.Write(frame)

	lenHdr := make([]byte, 2)
	if _, err := io.ReadFull(tConn, lenHdr); err != nil {
		t.Fatalf("TCP read len: %v", err)
	}
	tBuf := make([]byte, int(binary.BigEndian.Uint16(lenHdr)))
	if _, err := io.ReadFull(tConn, tBuf); err != nil {
		t.Fatalf("TCP read body: %v", err)
	}
	tResp, err := dnswire.Parse(tBuf)
	if err != nil || len(tResp.Answers) != 1 || !tResp.Answers[0].IP.Equal(net.ParseIP("172.16.0.1")) {
		t.Fatalf("unexpected TCP reply: %+v err=%v", tResp, err)
	}
}
