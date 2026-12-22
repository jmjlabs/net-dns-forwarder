package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/jmjlabs/net-dns-forwarder/internal/cache"
	"github.com/jmjlabs/net-dns-forwarder/internal/demo"
	"github.com/jmjlabs/net-dns-forwarder/internal/forwarder"
)

func main() {
	runDemo := flag.Bool("demo", false, "run self-contained caching, TTL-decay & sinkhole walkthrough and exit")
	udpAddr := flag.String("udp-addr", ":5353", "UDP DNS listen address")
	tcpAddr := flag.String("tcp-addr", ":5353", "TCP DNS listen address")
	upstreamsCSV := flag.String("upstreams", "1.1.1.1:53,8.8.8.8:53", "comma-separated upstream recursive DNS resolvers")
	blocklistCSV := flag.String("blocklist", "", "comma-separated blocked domains and subdomain suffixes")
	sinkholeMode := flag.String("sinkhole", "nxdomain", "sinkhole policy: nxdomain or zero-ip")
	hostsCSV := flag.String("hosts", "", "comma-separated split-horizon domain=ip overrides")
	cacheSize := flag.Int("cache-size", 4096, "maximum cached DNS responses")
	timeout := flag.Duration("timeout", 3*time.Second, "upstream query timeout")
	shutdownTimeout := flag.Duration("shutdown-timeout", 5*time.Second, "graceful drain timeout")
	flag.Parse()

	if *runDemo {
		if err := demo.RunCLI(os.Stdout); err != nil {
			os.Exit(1)
		}
		return
	}

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))

	var upstreams []string
	for _, u := range strings.Split(*upstreamsCSV, ",") {
		if s := strings.TrimSpace(u); s != "" {
			upstreams = append(upstreams, s)
		}
	}
	var blocked []string
	for _, b := range strings.Split(*blocklistCSV, ",") {
		if s := strings.TrimSpace(b); s != "" {
			blocked = append(blocked, s)
		}
	}

	hosts := make(map[string]net.IP)
	if *hostsCSV != "" {
		for _, pair := range strings.Split(*hostsCSV, ",") {
			eq := strings.IndexByte(pair, '=')
			if eq <= 0 {
				continue
			}
			h := strings.TrimSpace(pair[:eq])
			ip := net.ParseIP(strings.TrimSpace(pair[eq+1:]))
			if h != "" && ip != nil {
				hosts[h] = ip
			}
		}
	}

	srv, err := forwarder.New(forwarder.Config{
		UDPAddr:        *udpAddr,
		TCPAddr:        *tcpAddr,
		Upstreams:      upstreams,
		BlockedDomains: blocked,
		Sinkhole:       forwarder.SinkholeMode(*sinkholeMode),
		LocalHosts:     hosts,
		Cache:          cache.New(*cacheSize, 60*time.Second, nil),
		Timeout:        *timeout,
		Logger:         logger,
	})
	if err != nil {
		logger.Error("invalid dns forwarder configuration", "error", err)
		os.Exit(1)
	}

	if err := srv.Start(); err != nil {
		logger.Error("failed to bind dns forwarder sockets", "error", err)
		os.Exit(1)
	}
	logger.Info("dns forwarder listening", "udp", srv.UDPAddr(), "tcp", srv.TCPAddr(), "upstreams", upstreams)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	ctx, cancel := context.WithTimeout(context.Background(), *shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		logger.Error("shutdown error", "error", err)
		os.Exit(1)
	}
}
