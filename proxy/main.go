package main

import (
	"errors"
	"flag"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envIntOr(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		log.Printf("[config] ignoring invalid %s=%q; using default %d", key, v, fallback)
		return fallback
	}
	return n
}

func envDurationOr(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		log.Printf("[config] ignoring invalid %s=%q; using default %s", key, v, fallback)
		return fallback
	}
	return d
}

func envBoolOr(key string, fallback bool) bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
	if v == "" {
		return fallback
	}
	switch v {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		log.Printf("[config] ignoring invalid %s=%q; using default %t", key, v, fallback)
		return fallback
	}
}

func main() {
	listenAddr := flag.String("listen", envOr("PROXY_LISTEN", ":9999"), "transparent redirect listen address")
	upstreamsRaw := flag.String("upstreams", envOr("PROXY_UPSTREAMS", ""), "comma-separated upstream proxy URLs (http, https, tls+http, socks5, tls+socks5)")
	authFile := flag.String("auth-file", envOr("PROXY_AUTH_FILE", ""), "optional path to file containing default user:pass")
	poolPerIP := flag.Int("pool-per-ip", envIntOr("PROXY_POOL_PER_IP", 5), "pre-warmed outer connections per healthy upstream")
	maxAge := flag.Duration("max-age", envDurationOr("PROXY_MAX_AGE", 40*time.Second), "max idle age for pooled upstream connections")
	checkInterval := flag.Duration("check-interval", envDurationOr("PROXY_CHECK_INTERVAL", 30*time.Second), "upstream health check interval")
	checkTarget := flag.String("check-target", envOr("PROXY_CHECK_TARGET", "1.1.1.1:443"), "target host:port used for upstream health probes")
	verbose := flag.Bool("verbose", envBoolOr("PROXY_VERBOSE", false), "log per-connection routing details")
	flag.Parse()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	// Allow running cleanly in direct-only mode (PROXY_ENABLED=false / empty upstreams) without restart loops.
	if !envBoolOr("PROXY_ENABLED", true) || strings.TrimSpace(*upstreamsRaw) == "" {
		log.Printf("[init] proxy standby (PROXY_ENABLED=%s, upstreams empty); waiting for signal", envOr("PROXY_ENABLED", "true"))
		<-sigCh
		return
	}

	var defaultAuth string
	if *authFile != "" {
		data, err := os.ReadFile(*authFile)
		if err != nil {
			if os.IsNotExist(err) {
				log.Printf("[init] auth file %s not found; using inline URL credentials only", *authFile)
			} else {
				log.Fatalf("[init] failed to read auth file %s: %v", *authFile, err)
			}
		} else {
			defaultAuth = strings.TrimSpace(string(data))
		}
	}

	specs, err := ParseUpstreams(*upstreamsRaw, defaultAuth)
	if err != nil {
		log.Fatalf("[init] invalid upstreams: %v", err)
	}

	p, err := NewPoolProxy(Config{
		Upstreams:     specs,
		PoolPerIP:     *poolPerIP,
		MaxAge:        *maxAge,
		CheckInterval: *checkInterval,
		CheckTarget:   *checkTarget,
		Verbose:       *verbose,
	})
	if err != nil {
		log.Fatalf("[init] proxy setup failed: %v", err)
	}

	ln, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("[init] listen %s failed: %v", *listenAddr, err)
	}
	log.Printf("[init] vpn-pool-proxy listening on %s (%d upstreams, pool=%d/ip, maxAge=%s, check=%s)",
		*listenAddr, len(specs), *poolPerIP, *maxAge, *checkInterval)

	p.Start()
	defer p.Close()

	var connWG sync.WaitGroup
	go func() {
		<-sigCh
		log.Printf("[init] shutting down")
		_ = ln.Close()
	}()

	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				break
			}
			log.Printf("[accept] transient error: %v", err)
			time.Sleep(20 * time.Millisecond)
			continue
		}
		connWG.Add(1)
		go func(client net.Conn) {
			defer connWG.Done()
			dst, err := getOriginalDst(client)
			if err != nil {
				log.Printf("[redir] getOriginalDst failed from %s: %v", client.RemoteAddr(), err)
				_ = client.Close()
				return
			}
			if err := p.ProxyConn(client, dst); err != nil && *verbose {
				log.Printf("[redir] dst=%s failed: %v", dst, err)
			}
		}(c)
	}

	// Wait briefly for active relays to finish on shutdown.
	done := make(chan struct{})
	go func() {
		connWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Printf("[init] shutdown drain timeout reached")
	}
}
