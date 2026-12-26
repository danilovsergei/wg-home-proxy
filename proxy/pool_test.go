package main

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func startEchoServer(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln
}

func startMockHTTPProxy(t *testing.T, useTLS bool, srvTLS *tls.Config, dropFirstReal bool) (string, *atomic.Int32, *atomic.Bool) {
	t.Helper()
	var ln net.Listener
	var err error
	if useTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("mock proxy listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var count atomic.Int32
	var dropped atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				count.Add(1)
				br := bufio.NewReader(conn)
				reqLine, err := br.ReadString('\n')
				if err != nil {
					return
				}
				fields := strings.Fields(reqLine)
				if len(fields) < 2 || fields[0] != "CONNECT" {
					_, _ = conn.Write([]byte("HTTP/1.1 400 Bad Request\r\n\r\n"))
					return
				}
				target := fields[1]
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				// Health check probe targets 1.1.1.1:443 -> immediately ACK without external dial.
				if target == "1.1.1.1:443" {
					_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
					return
				}
				if dropFirstReal && !dropped.Swap(true) {
					return
				}
				dst, err := net.DialTimeout("tcp", target, 2*time.Second)
				if err != nil {
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
					return
				}
				defer dst.Close()
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(dst, br)
					closeWrite(dst)
					close(done)
				}()
				_, _ = io.Copy(conn, dst)
				closeWrite(conn)
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), &count, &dropped
}

func waitUntil(t *testing.T, timeout time.Duration, fn func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting: %s", msg)
}

func roundTripEcho(t *testing.T, p *PoolProxy, target, payload string) string {
	t.Helper()
	client, proxySide := net.Pipe()
	defer client.Close()
	errCh := make(chan error, 1)
	go func() {
		errCh <- p.ProxyConn(proxySide, target)
	}()
	if _, err := client.Write([]byte(payload)); err != nil {
		t.Fatalf("write payload: %v", err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	_ = client.Close()
	if err := <-errCh; err != nil {
		t.Fatalf("ProxyConn returned error: %v", err)
	}
	return string(buf)
}

func TestPoolProxyPrewarmAndRefill(t *testing.T) {
	srvTLS, cliTLS := selfSignedTLSConfig(t)
	echo := startEchoServer(t)
	proxyAddr, _, _ := startMockHTTPProxy(t, true, srvTLS, false)

	specs, err := ParseUpstreams("https://"+proxyAddr+"?sni=proxy.test", "u:p")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	p, err := NewPoolProxy(Config{
		Upstreams:        specs,
		PoolPerIP:        3,
		MaxAge:           10 * time.Second,
		CheckInterval:    5 * time.Second,
		CheckTarget:      "1.1.1.1:443",
		TLSConfig:        cliTLS,
		DialTimeout:      2 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		PruneInterval:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPoolProxy: %v", err)
	}
	p.Start()
	t.Cleanup(p.Close)

	waitUntil(t, 2*time.Second, func() bool {
		return p.IsHealthy(proxyAddr) && p.PoolLen(proxyAddr) == 3
	}, "pool filled to 3")

	if got := roundTripEcho(t, p, echo.Addr().String(), "ping-over-tls-pool"); got != "ping-over-tls-pool" {
		t.Fatalf("got %q, want ping-over-tls-pool", got)
	}

	waitUntil(t, 2*time.Second, func() bool {
		return p.PoolLen(proxyAddr) == 3
	}, "pool refilled back to 3")
}

func TestPoolProxyPrunesExpired(t *testing.T) {
	echo := startEchoServer(t)
	proxyAddr, conns, _ := startMockHTTPProxy(t, false, nil, false)

	specs, err := ParseUpstreams("http://"+proxyAddr, "")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	p, err := NewPoolProxy(Config{
		Upstreams:        specs,
		PoolPerIP:        2,
		MaxAge:           80 * time.Millisecond,
		CheckInterval:    5 * time.Second,
		CheckTarget:      "1.1.1.1:443",
		DialTimeout:      2 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		PruneInterval:    30 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPoolProxy: %v", err)
	}
	p.Start()
	t.Cleanup(p.Close)

	waitUntil(t, 2*time.Second, func() bool {
		return p.IsHealthy(proxyAddr) && p.PoolLen(proxyAddr) == 2
	}, "pool filled to 2")

	before := conns.Load()
	waitUntil(t, 2*time.Second, func() bool {
		return conns.Load() > before
	}, "background prune replaced expired pooled connections")

	if got := roundTripEcho(t, p, echo.Addr().String(), "fresh"); got != "fresh" {
		t.Fatalf("got %q, want fresh", got)
	}
}

func TestPoolProxyRetriesStalePooledConn(t *testing.T) {
	echo := startEchoServer(t)
	proxyAddr, _, dropped := startMockHTTPProxy(t, false, nil, true)

	specs, err := ParseUpstreams("http://"+proxyAddr, "")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	p, err := NewPoolProxy(Config{
		Upstreams:        specs,
		PoolPerIP:        2,
		MaxAge:           10 * time.Second,
		CheckInterval:    5 * time.Second,
		CheckTarget:      "1.1.1.1:443",
		DialTimeout:      2 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		PruneInterval:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPoolProxy: %v", err)
	}
	p.Start()
	t.Cleanup(p.Close)

	waitUntil(t, 2*time.Second, func() bool {
		return p.IsHealthy(proxyAddr) && p.PoolLen(proxyAddr) == 2
	}, "pool filled")

	if got := roundTripEcho(t, p, echo.Addr().String(), "retry-ok"); got != "retry-ok" {
		t.Fatalf("got %q, want retry-ok", got)
	}
	if !dropped.Load() {
		t.Fatal("expected first pooled connection to be dropped to exercise retry")
	}
}

func TestPoolProxyFailoverAndSOCKS5Relay(t *testing.T) {
	echo := startEchoServer(t)

	// Failing upstream (closes immediately).
	badLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("bad listen: %v", err)
	}
	t.Cleanup(func() { _ = badLn.Close() })
	go func() {
		for {
			c, err := badLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Healthy SOCKS5 upstream.
	s5Ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("socks5 listen: %v", err)
	}
	t.Cleanup(func() { _ = s5Ln.Close() })
	go func() {
		for {
			c, err := s5Ln.Accept()
			if err != nil {
				return
			}
			go mockSOCKS5Server(t, c, "user", "pass", 0x00, func(conn net.Conn, target string) {
				if target == "1.1.1.1:443" {
					return
				}
				dst, err := net.DialTimeout("tcp", target, 2*time.Second)
				if err != nil {
					return
				}
				defer dst.Close()
				done := make(chan struct{})
				go func() {
					_, _ = io.Copy(dst, conn)
					closeWrite(dst)
					close(done)
				}()
				_, _ = io.Copy(conn, dst)
				closeWrite(conn)
				<-done
			})
		}
	}()

	raw := "http://" + badLn.Addr().String() + ",socks5://user:pass@" + s5Ln.Addr().String()
	specs, err := ParseUpstreams(raw, "")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	p, err := NewPoolProxy(Config{
		Upstreams:        specs,
		PoolPerIP:        2,
		MaxAge:           10 * time.Second,
		CheckInterval:    5 * time.Second,
		CheckTarget:      "1.1.1.1:443",
		DialTimeout:      1 * time.Second,
		HandshakeTimeout: 2 * time.Second,
		PruneInterval:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewPoolProxy: %v", err)
	}
	p.Start()
	t.Cleanup(p.Close)

	waitUntil(t, 2*time.Second, func() bool {
		return p.IsHealthy(s5Ln.Addr().String()) && !p.IsHealthy(badLn.Addr().String())
	}, "healthy socks5 enabled and bad upstream disabled")

	if got := roundTripEcho(t, p, echo.Addr().String(), "via-socks5"); got != "via-socks5" {
		t.Fatalf("got %q, want via-socks5", got)
	}
}
