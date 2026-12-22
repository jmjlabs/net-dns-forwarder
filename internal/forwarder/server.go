package forwarder

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jmjlabs/net-dns-forwarder/internal/cache"
	"github.com/jmjlabs/net-dns-forwarder/internal/dnswire"
)

// SinkholeMode controls how blocked domains are answered.
type SinkholeMode string

// Supported sinkhole policies.
const (
	SinkholeNXDomain SinkholeMode = "nxdomain"
	SinkholeZeroIP   SinkholeMode = "zero-ip"
)

// UpstreamFunc forwards a single RFC 1035 query to an upstream recursive resolver.
type UpstreamFunc func(ctx context.Context, upstream string, query dnswire.Message) (dnswire.Message, error)

// Metrics exports live operational counters for the caching DNS forwarder.
type Metrics struct {
	QueriesTotal    uint64 `json:"queries_total"`
	CacheHits       uint64 `json:"cache_hits"`
	CacheMisses     uint64 `json:"cache_misses"`
	BlockedQueries  uint64 `json:"blocked_queries"`
	LocalOverrides  uint64 `json:"local_overrides"`
	UpstreamQueries uint64 `json:"upstream_queries"`
	UpstreamErrors  uint64 `json:"upstream_errors"`
	CachedEntries   int    `json:"cached_entries"`
}

// Config configures the UDP + TCP caching DNS forwarder and sinkhole filter.
type Config struct {
	UDPAddr        string
	TCPAddr        string
	Upstreams      []string
	BlockedDomains []string
	Sinkhole       SinkholeMode
	LocalHosts     map[string]net.IP
	Cache          *cache.Cache
	UpstreamFn     UpstreamFunc
	Timeout        time.Duration
	Logger         *slog.Logger
}

// Server serves concurrent UDP and TCP RFC 1035 DNS queries with caching, sinkholing, and upstream failover.
type Server struct {
	cfg             Config
	cache           *cache.Cache
	upstreams       []string
	blockedSuffixes []string
	localHosts      map[string]net.IP
	upstreamFn      UpstreamFunc
	logger          *slog.Logger

	udpConn net.PacketConn
	tcpLn   net.Listener
	mu      sync.Mutex
	started bool
	closing atomic.Bool
	wg      sync.WaitGroup

	inflightMu sync.Mutex
	inflight   map[string]*inflightCall

	queriesTotal    atomic.Uint64
	cacheHits       atomic.Uint64
	cacheMisses     atomic.Uint64
	blockedQueries  atomic.Uint64
	localOverrides  atomic.Uint64
	upstreamQueries atomic.Uint64
	upstreamErrors  atomic.Uint64
}

type inflightResult struct {
	msg dnswire.Message
	err error
}

type inflightCall struct {
	done chan struct{}
	res  inflightResult
}

// New validates Config and constructs a caching DNS Forwarder Server.
func New(cfg Config) (*Server, error) {
	upstreams := cfg.Upstreams
	if len(upstreams) == 0 {
		upstreams = []string{"1.1.1.1:53", "8.8.8.8:53"}
	}
	if cfg.Sinkhole == "" {
		cfg.Sinkhole = SinkholeNXDomain
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	c := cfg.Cache
	if c == nil {
		c = cache.New(2048, 60*time.Second, nil)
	}
	uFn := cfg.UpstreamFn
	if uFn == nil {
		uFn = defaultNetworkUpstream(cfg.Timeout)
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	var suffixes []string
	for _, raw := range cfg.BlockedDomains {
		norm := dnswire.NormalizeName(strings.TrimPrefix(strings.TrimSpace(raw), "*."))
		if norm != "" {
			suffixes = append(suffixes, norm)
		}
	}

	hosts := make(map[string]net.IP, len(cfg.LocalHosts))
	for k, ip := range cfg.LocalHosts {
		if norm := dnswire.NormalizeName(k); norm != "" && ip != nil {
			hosts[norm] = ip
		}
	}

	return &Server{
		cfg:             cfg,
		cache:           c,
		upstreams:       upstreams,
		blockedSuffixes: suffixes,
		localHosts:      hosts,
		upstreamFn:      uFn,
		logger:          logger,
		inflight:        make(map[string]*inflightCall),
	}, nil
}

// Start binds configured UDP and/or TCP listeners and starts serving DNS traffic.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.started {
		return errors.New("dns forwarder already started")
	}
	if s.cfg.UDPAddr == "" && s.cfg.TCPAddr == "" {
		return errors.New("at least one of UDPAddr or TCPAddr is required")
	}

	if s.cfg.UDPAddr != "" {
		pc, err := net.ListenPacket("udp", s.cfg.UDPAddr)
		if err != nil {
			return err
		}
		s.udpConn = pc
	}
	if s.cfg.TCPAddr != "" {
		ln, err := net.Listen("tcp", s.cfg.TCPAddr)
		if err != nil {
			if s.udpConn != nil {
				_ = s.udpConn.Close()
			}
			return err
		}
		s.tcpLn = ln
	}

	s.started = true
	if s.udpConn != nil {
		s.wg.Add(1)
		go s.serveUDPLoop()
	}
	if s.tcpLn != nil {
		s.wg.Add(1)
		go s.serveTCPLoop()
	}
	return nil
}

// UDPAddr returns the bound UDP socket address.
func (s *Server) UDPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.udpConn == nil {
		return ""
	}
	return s.udpConn.LocalAddr().String()
}

// TCPAddr returns the bound TCP socket address.
func (s *Server) TCPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tcpLn == nil {
		return ""
	}
	return s.tcpLn.Addr().String()
}

// Snapshot returns current operational telemetry counters.
func (s *Server) Snapshot() Metrics {
	return Metrics{
		QueriesTotal:    s.queriesTotal.Load(),
		CacheHits:       s.cacheHits.Load(),
		CacheMisses:     s.cacheMisses.Load(),
		BlockedQueries:  s.blockedQueries.Load(),
		LocalOverrides:  s.localOverrides.Load(),
		UpstreamQueries: s.upstreamQueries.Load(),
		UpstreamErrors:  s.upstreamErrors.Load(),
		CachedEntries:   s.cache.Len(),
	}
}

// Shutdown closes listeners and waits for active query handlers to drain.
func (s *Server) Shutdown(ctx context.Context) error {
	if !s.closing.CompareAndSwap(false, true) {
		return nil
	}
	s.mu.Lock()
	uc := s.udpConn
	tl := s.tcpLn
	s.mu.Unlock()

	if uc != nil {
		_ = uc.Close()
	}
	if tl != nil {
		_ = tl.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// HandleQuery evaluates a parsed DNS query against blocklist, local overrides, TTL cache, and singleflight upstreams.
func (s *Server) HandleQuery(ctx context.Context, req dnswire.Message) (dnswire.Message, string) {
	s.queriesTotal.Add(1)

	baseHdr := dnswire.Header{
		ID:     req.Header.ID,
		QR:     true,
		Opcode: req.Header.Opcode,
		RD:     req.Header.RD,
		RA:     true,
	}

	if len(req.Questions) == 0 {
		baseHdr.Rcode = dnswire.RcodeFormErr
		return dnswire.Message{Header: baseHdr}, "FORMERR"
	}

	q := req.Questions[0]
	qName := dnswire.NormalizeName(q.Name)

	// 1. Domain & subdomain sinkhole policy
	if s.isBlocked(qName) {
		s.blockedQueries.Add(1)
		resp := dnswire.Message{
			Header:    baseHdr,
			Questions: req.Questions,
		}
		if s.cfg.Sinkhole == SinkholeZeroIP && (q.Type == dnswire.TypeA || q.Type == dnswire.TypeAAAA) {
			zeroIP := net.IPv4zero
			if q.Type == dnswire.TypeAAAA {
				zeroIP = net.IPv6zero
			}
			resp.Answers = []dnswire.ResourceRecord{
				{Name: qName, Type: q.Type, Class: dnswire.ClassIN, TTL: 60, IP: zeroIP},
			}
			return resp, "BLOCKED_ZERO_IP"
		}
		resp.Header.Rcode = dnswire.RcodeNXDomain
		return resp, "BLOCKED_NXDOMAIN"
	}

	// 2. Local split-horizon host overrides
	if ip, ok := s.localHosts[qName]; ok {
		isV4 := ip.To4() != nil
		if (q.Type == dnswire.TypeA && isV4) || (q.Type == dnswire.TypeAAAA && !isV4) {
			s.localOverrides.Add(1)
			resp := dnswire.Message{
				Header:    baseHdr,
				Questions: req.Questions,
				Answers: []dnswire.ResourceRecord{
					{Name: qName, Type: q.Type, Class: dnswire.ClassIN, TTL: 300, IP: ip},
				},
			}
			return resp, "LOCAL_OVERRIDE"
		}
	}

	// 3. TTL-decaying LRU cache lookup
	if cached, hit := s.cache.Get(q, req.Header.ID); hit {
		s.cacheHits.Add(1)
		return cached, "CACHE_HIT"
	}
	s.cacheMisses.Add(1)

	// 4. Coalesced upstream forwarding with randomized TXID and failover
	resp, err := s.fetchCoalesced(ctx, q)
	if err != nil {
		baseHdr.Rcode = dnswire.RcodeServFail
		return dnswire.Message{Header: baseHdr, Questions: req.Questions}, "UPSTREAM_SERVFAIL"
	}

	resp.Header.ID = req.Header.ID
	resp.Header.QR = true
	resp.Header.RA = true
	return resp, "UPSTREAM_MISS"
}

func (s *Server) fetchCoalesced(ctx context.Context, q dnswire.Question) (dnswire.Message, error) {
	key := cache.MakeKey(q)

	s.inflightMu.Lock()
	if call, busy := s.inflight[key]; busy {
		s.inflightMu.Unlock()
		select {
		case <-ctx.Done():
			return dnswire.Message{}, ctx.Err()
		case <-call.done:
			return call.res.msg, call.res.err
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	s.inflight[key] = call
	s.inflightMu.Unlock()

	msg, err := s.queryUpstreams(ctx, q)
	if err == nil {
		s.cache.Put(q, msg)
	}

	call.res = inflightResult{msg: msg, err: err}
	close(call.done)

	s.inflightMu.Lock()
	delete(s.inflight, key)
	s.inflightMu.Unlock()

	return msg, err
}

func (s *Server) queryUpstreams(ctx context.Context, q dnswire.Question) (dnswire.Message, error) {
	var lastErr error
	for _, up := range s.upstreams {
		s.upstreamQueries.Add(1)
		upQuery := dnswire.Message{
			Header: dnswire.Header{
				ID:      randID(),
				RD:      true,
				QDCount: 1,
			},
			Questions: []dnswire.Question{q},
		}
		resp, err := s.upstreamFn(ctx, up, upQuery)
		if err != nil {
			s.upstreamErrors.Add(1)
			lastErr = err
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream resolvers configured")
	}
	return dnswire.Message{}, lastErr
}

func (s *Server) isBlocked(domain string) bool {
	for _, blocked := range s.blockedSuffixes {
		if domain == blocked || strings.HasSuffix(domain, "."+blocked) {
			return true
		}
	}
	return false
}

func (s *Server) serveUDPLoop() {
	defer s.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, peer, err := s.udpConn.ReadFrom(buf)
		if err != nil {
			if s.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		s.wg.Add(1)
		go func(raw []byte, addr net.Addr) {
			defer s.wg.Done()
			qMsg, pErr := dnswire.Parse(raw)
			if pErr != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeout)
			resp, _ := s.HandleQuery(ctx, qMsg)
			cancel()

			out, mErr := resp.Marshal()
			if mErr != nil {
				return
			}
			// RFC 1035 classic UDP 512-byte ceiling: mark TC=1 if response exceeds 512 bytes so client retries over TCP!
			if len(out) > 512 {
				trunc := dnswire.Message{
					Header:    resp.Header,
					Questions: resp.Questions,
				}
				trunc.Header.TC = true
				out, _ = trunc.Marshal()
			}
			_, _ = s.udpConn.WriteTo(out, addr)
		}(pkt, peer)
	}
}

func (s *Server) serveTCPLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if s.closing.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(s.cfg.Timeout))
			lenHdr := make([]byte, 2)
			if _, rErr := io.ReadFull(c, lenHdr); rErr != nil {
				return
			}
			qLen := int(binary.BigEndian.Uint16(lenHdr))
			qBuf := make([]byte, qLen)
			if _, rErr := io.ReadFull(c, qBuf); rErr != nil {
				return
			}
			qMsg, pErr := dnswire.Parse(qBuf)
			if pErr != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeout)
			resp, _ := s.HandleQuery(ctx, qMsg)
			cancel()

			rawOut, mErr := resp.Marshal()
			if mErr != nil {
				return
			}
			frame := make([]byte, 2+len(rawOut))
			binary.BigEndian.PutUint16(frame[0:2], uint16(len(rawOut)))
			copy(frame[2:], rawOut)
			_, _ = c.Write(frame)
		}(conn)
	}
}

func defaultNetworkUpstream(timeout time.Duration) UpstreamFunc {
	return func(ctx context.Context, upstream string, query dnswire.Message) (dnswire.Message, error) {
		rawQ, err := query.Marshal()
		if err != nil {
			return dnswire.Message{}, err
		}
		dialer := &net.Dialer{Timeout: timeout}
		uConn, err := dialer.DialContext(ctx, "udp", upstream)
		if err != nil {
			return dnswire.Message{}, err
		}
		_ = uConn.SetDeadline(time.Now().Add(timeout))
		_, wErr := uConn.Write(rawQ)
		if wErr != nil {
			_ = uConn.Close()
			return dnswire.Message{}, wErr
		}
		buf := make([]byte, 4096)
		n, rErr := uConn.Read(buf)
		_ = uConn.Close()
		if rErr != nil {
			return dnswire.Message{}, rErr
		}
		resp, err := dnswire.Parse(buf[:n])
		if err != nil {
			return dnswire.Message{}, err
		}
		if resp.Header.ID != query.Header.ID {
			return dnswire.Message{}, errors.New("upstream transaction ID mismatch")
		}
		if !resp.Header.TC {
			return resp, nil
		}

		// TCP retry on upstream truncation
		tConn, err := dialer.DialContext(ctx, "tcp", upstream)
		if err != nil {
			return dnswire.Message{}, err
		}
		defer tConn.Close()
		_ = tConn.SetDeadline(time.Now().Add(timeout))
		frame := make([]byte, 2+len(rawQ))
		binary.BigEndian.PutUint16(frame[0:2], uint16(len(rawQ)))
		copy(frame[2:], rawQ)
		if _, err := tConn.Write(frame); err != nil {
			return dnswire.Message{}, err
		}
		lenHdr := make([]byte, 2)
		if _, err := io.ReadFull(tConn, lenHdr); err != nil {
			return dnswire.Message{}, err
		}
		mBuf := make([]byte, int(binary.BigEndian.Uint16(lenHdr)))
		if _, err := io.ReadFull(tConn, mBuf); err != nil {
			return dnswire.Message{}, err
		}
		return dnswire.Parse(mBuf)
	}
}

func randID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano() & 0xffff)
	}
	return binary.BigEndian.Uint16(b[:])
}
