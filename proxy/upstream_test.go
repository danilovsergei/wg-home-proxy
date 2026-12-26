package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

func selfSignedTLSConfig(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "proxy.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"proxy.test"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}
	serverCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	clientCfg := &tls.Config{InsecureSkipVerify: true}
	return serverCfg, clientCfg
}

func TestParseUpstreams(t *testing.T) {
	t.Run("supported schemes and SNI override", func(t *testing.T) {
		raw := "https://inline:secret@10.0.0.1:7070?sni=edge.example.com, tls+http://10.0.0.2:7070, http://10.0.0.3:8080, socks5://10.0.0.4:1080, tls+socks5://10.0.0.5:1081?sni=s5.example.com"
		specs, err := ParseUpstreams(raw, "fallback:pass")
		if err != nil {
			t.Fatalf("ParseUpstreams error: %v", err)
		}
		if len(specs) != 5 {
			t.Fatalf("got %d specs, want 5", len(specs))
		}

		if specs[0].Protocol != ProtoHTTP || !specs[0].UseTLS || specs[0].ServerName != "edge.example.com" || specs[0].Username != "inline" || specs[0].Password != "secret" {
			t.Fatalf("spec[0] mismatch: %+v", specs[0])
		}
		if red := specs[0].RedactedURL(); strings.Contains(red, "secret") || !strings.Contains(red, "https://") {
			t.Fatalf("spec[0] RedactedURL leaked or malformed: %q", red)
		}

		if specs[1].Protocol != ProtoHTTP || !specs[1].UseTLS || specs[1].ServerName != "10.0.0.2" || specs[1].Username != "fallback" || specs[1].Password != "pass" {
			t.Fatalf("spec[1] mismatch: %+v", specs[1])
		}
		if specs[2].Protocol != ProtoHTTP || specs[2].UseTLS || specs[2].Addr != "10.0.0.3:8080" {
			t.Fatalf("spec[2] mismatch: %+v", specs[2])
		}
		if specs[3].Protocol != ProtoSOCKS5 || specs[3].UseTLS || specs[3].Addr != "10.0.0.4:1080" {
			t.Fatalf("spec[3] mismatch: %+v", specs[3])
		}
		if specs[4].Protocol != ProtoSOCKS5 || !specs[4].UseTLS || specs[4].ServerName != "s5.example.com" {
			t.Fatalf("spec[4] mismatch: %+v", specs[4])
		}
	})

	t.Run("default ports", func(t *testing.T) {
		specs, err := ParseUpstreams("https://proxy.example.com, http://proxy.example.com, socks5://proxy.example.com", "")
		if err != nil {
			t.Fatalf("ParseUpstreams error: %v", err)
		}
		if specs[0].Addr != "proxy.example.com:443" || specs[1].Addr != "proxy.example.com:80" || specs[2].Addr != "proxy.example.com:1080" {
			t.Fatalf("unexpected default ports: %+v", specs)
		}
	})

	t.Run("rejects invalid schemes and missing host", func(t *testing.T) {
		cases := []string{
			"ftp://proxy.example.com:21",
			"https://:7070",
			"https://proxy.example.com:99999",
			"not-a-url",
		}
		for _, tc := range cases {
			if _, err := ParseUpstreams(tc, ""); err == nil {
				t.Errorf("expected error for %q, got nil", tc)
			}
		}
	})

	t.Run("redacts credentials in parse errors", func(t *testing.T) {
		badCases := []string{
			"ftp://alice:supersecret@proxy.example.com:21",
			"https://alice:bad%ZZpass@proxy.example.com:7070",
			"https://alice:secret2@:7070",
		}
		for _, tc := range badCases {
			_, err := ParseUpstreams(tc, "")
			if err == nil {
				t.Fatalf("expected error for %q, got nil", tc)
			}
			msg := err.Error()
			if strings.Contains(msg, "supersecret") || strings.Contains(msg, "bad%ZZpass") || strings.Contains(msg, "secret2") {
				t.Fatalf("error leaked credential for %q: %s", tc, msg)
			}
		}
	})

	t.Run("redacts password-only URL", func(t *testing.T) {
		spec := UpstreamSpec{Protocol: ProtoHTTP, UseTLS: true, Addr: "10.0.0.1:7070", Host: "10.0.0.1", Password: "onlypass"}
		if got := spec.RedactedURL(); got != "https://***@10.0.0.1:7070" {
			t.Fatalf("got %q, want https://***@10.0.0.1:7070", got)
		}
	})
}

func TestHTTPConnectHandshake(t *testing.T) {
	t.Run("sends basic auth and preserves buffered bytes", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()

		wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:wonder"))
		errCh := make(chan error, 1)
		go func() {
			br := bufio.NewReader(server)
			var reqLines []string
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					errCh <- err
					return
				}
				if line == "\r\n" {
					break
				}
				reqLines = append(reqLines, strings.TrimSpace(line))
			}
			got := strings.Join(reqLines, "\n")
			if !strings.Contains(got, "CONNECT 1.1.1.1:443 HTTP/1.1") {
				errCh <- io.ErrUnexpectedEOF
				return
			}
			if !strings.Contains(got, "Proxy-Authorization: "+wantAuth) {
				errCh <- io.ErrNoProgress
				return
			}
			_, err := server.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\nHELLO"))
			errCh <- err
		}()

		spec := UpstreamSpec{Protocol: ProtoHTTP, Addr: "127.0.0.1:0", Username: "alice", Password: "wonder"}
		br, err := spec.HandshakeTarget(client, "1.1.1.1:443", 2*time.Second)
		if err != nil {
			t.Fatalf("HandshakeTarget error: %v", err)
		}
		if srvErr := <-errCh; srvErr != nil {
			t.Fatalf("server check failed: %v", srvErr)
		}
		buf := make([]byte, 5)
		if _, err := io.ReadFull(br, buf); err != nil {
			t.Fatalf("read buffered bytes: %v", err)
		}
		if string(buf) != "HELLO" {
			t.Fatalf("got buffered %q, want HELLO", buf)
		}
	})

	t.Run("non-200 status returns error", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		go func() {
			br := bufio.NewReader(server)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = server.Write([]byte("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"))
		}()

		spec := UpstreamSpec{Protocol: ProtoHTTP, Addr: "127.0.0.1:0"}
		if _, err := spec.HandshakeTarget(client, "1.1.1.1:443", 2*time.Second); err == nil {
			t.Fatal("expected error on HTTP 407, got nil")
		}
	})

	t.Run("rejects non-HTTP1 status line and oversized headers", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		go func() {
			br := bufio.NewReader(server)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = server.Write([]byte("JUNK 200 OK\r\n\r\n"))
		}()
		spec := UpstreamSpec{Protocol: ProtoHTTP, Addr: "127.0.0.1:0"}
		if _, err := spec.HandshakeTarget(client, "1.1.1.1:443", 2*time.Second); err == nil {
			t.Fatal("expected error on non-HTTP/1 status line")
		}

		c2, s2 := net.Pipe()
		defer c2.Close()
		defer s2.Close()
		go func() {
			br := bufio.NewReader(s2)
			for {
				line, err := br.ReadString('\n')
				if err != nil || line == "\r\n" {
					break
				}
			}
			_, _ = s2.Write([]byte("HTTP/1.1 200 OK\r\nX-Big: " + strings.Repeat("a", maxHTTPHeaderBytes+1) + "\r\n\r\n"))
		}()
		if _, err := spec.HandshakeTarget(c2, "1.1.1.1:443", 2*time.Second); err == nil {
			t.Fatal("expected error on oversized HTTP header")
		}
	})

	t.Run("rejects CRLF in target", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		spec := UpstreamSpec{Protocol: ProtoHTTP, Addr: "127.0.0.1:0"}
		if _, err := spec.HandshakeTarget(client, "1.1.1.1:443\r\nX-Inject: 1", 2*time.Second); err == nil {
			t.Fatal("expected error on CRLF target")
		}
	})
}

func TestHTTPSConnectOverTLS(t *testing.T) {
	srvTLS, cliTLS := selfSignedTLSConfig(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		br := bufio.NewReader(conn)
		for {
			line, err := br.ReadString('\n')
			if err != nil || line == "\r\n" {
				break
			}
		}
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\n\r\n"))
	}()

	specs, err := ParseUpstreams("https://"+ln.Addr().String()+"?sni=proxy.test", "u:p")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	conn, err := specs[0].DialUpstreamConn(context.Background(), cliTLS, 2*time.Second)
	if err != nil {
		t.Fatalf("DialUpstreamConn: %v", err)
	}
	defer conn.Close()
	if _, err := specs[0].HandshakeTarget(conn, "1.1.1.1:443", 2*time.Second); err != nil {
		t.Fatalf("HandshakeTarget: %v", err)
	}
}

func mockSOCKS5Server(t *testing.T, conn net.Conn, wantUser, wantPass string, replyCode byte, afterHandshake func(net.Conn, string)) {
	t.Helper()
	defer conn.Close()
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if wantUser != "" {
		_, _ = conn.Write([]byte{0x05, 0x02})
		authHdr := make([]byte, 2)
		if _, err := io.ReadFull(conn, authHdr); err != nil || authHdr[0] != 0x01 {
			return
		}
		u := make([]byte, authHdr[1])
		_, _ = io.ReadFull(conn, u)
		pLen := make([]byte, 1)
		_, _ = io.ReadFull(conn, pLen)
		p := make([]byte, pLen[0])
		_, _ = io.ReadFull(conn, p)
		if string(u) != wantUser || string(p) != wantPass {
			_, _ = conn.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = conn.Write([]byte{0x01, 0x00})
	} else {
		_, _ = conn.Write([]byte{0x05, 0x00})
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		_, _ = io.ReadFull(conn, b)
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		_, _ = io.ReadFull(conn, l)
		b := make([]byte, l[0])
		_, _ = io.ReadFull(conn, b)
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		_, _ = io.ReadFull(conn, b)
		host = net.IP(b).String()
	}
	portBuf := make([]byte, 2)
	_, _ = io.ReadFull(conn, portBuf)
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, big.NewInt(int64(port)).String())

	_, _ = conn.Write([]byte{0x05, replyCode, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	if replyCode == 0x00 && afterHandshake != nil {
		afterHandshake(conn, target)
	}
}

func TestSOCKS5Handshake(t *testing.T) {
	t.Run("no-auth IPv4 target", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		targetCh := make(chan string, 1)
		go mockSOCKS5Server(t, server, "", "", 0x00, func(_ net.Conn, target string) {
			targetCh <- target
		})

		spec := UpstreamSpec{Protocol: ProtoSOCKS5, Addr: "127.0.0.1:0"}
		if _, err := spec.HandshakeTarget(client, "1.1.1.1:443", 2*time.Second); err != nil {
			t.Fatalf("HandshakeTarget: %v", err)
		}
		if got := <-targetCh; got != "1.1.1.1:443" {
			t.Fatalf("got target %q, want 1.1.1.1:443", got)
		}
	})

	t.Run("RFC 1929 user/pass auth with domain target", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		targetCh := make(chan string, 1)
		go mockSOCKS5Server(t, server, "bob", "s3cr3t", 0x00, func(_ net.Conn, target string) {
			targetCh <- target
		})

		spec := UpstreamSpec{Protocol: ProtoSOCKS5, Addr: "127.0.0.1:0", Username: "bob", Password: "s3cr3t"}
		if _, err := spec.HandshakeTarget(client, "example.com:443", 2*time.Second); err != nil {
			t.Fatalf("HandshakeTarget: %v", err)
		}
		if got := <-targetCh; got != "example.com:443" {
			t.Fatalf("got target %q, want example.com:443", got)
		}
	})

	t.Run("auth failure returns error", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		go mockSOCKS5Server(t, server, "bob", "right", 0x00, nil)

		spec := UpstreamSpec{Protocol: ProtoSOCKS5, Addr: "127.0.0.1:0", Username: "bob", Password: "wrong"}
		if _, err := spec.HandshakeTarget(client, "1.1.1.1:443", 2*time.Second); err == nil {
			t.Fatal("expected error on bad SOCKS5 password, got nil")
		}
	})

	t.Run("rejects bad RFC 1929 auth version byte", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		go func() {
			buf := make([]byte, 4)
			_, _ = io.ReadFull(server, buf)
			_, _ = server.Write([]byte{0x05, 0x02})
			hdr := make([]byte, 2)
			_, _ = io.ReadFull(server, hdr)
			u := make([]byte, hdr[1])
			_, _ = io.ReadFull(server, u)
			pl := make([]byte, 1)
			_, _ = io.ReadFull(server, pl)
			p := make([]byte, pl[0])
			_, _ = io.ReadFull(server, p)
			_, _ = server.Write([]byte{0x05, 0x00}) // invalid version 0x05 (want 0x01)
		}()

		spec := UpstreamSpec{Protocol: ProtoSOCKS5, Addr: "127.0.0.1:0", Username: "bob", Password: "pw"}
		if _, err := spec.HandshakeTarget(client, "1.1.1.1:443", 2*time.Second); err == nil {
			t.Fatal("expected error on bad RFC 1929 version byte")
		}
	})

	t.Run("target connect failure returns error", func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		go mockSOCKS5Server(t, server, "", "", 0x05, nil)

		spec := UpstreamSpec{Protocol: ProtoSOCKS5, Addr: "127.0.0.1:0"}
		if _, err := spec.HandshakeTarget(client, "1.1.1.1:443", 2*time.Second); err == nil {
			t.Fatal("expected error on SOCKS5 REP=0x05, got nil")
		}
	})

	t.Run("tls+socks5 dial and handshake", func(t *testing.T) {
		srvTLS, cliTLS := selfSignedTLSConfig(t)
		ln, err := tls.Listen("tcp", "127.0.0.1:0", srvTLS)
		if err != nil {
			t.Fatalf("tls listen: %v", err)
		}
		defer ln.Close()
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mockSOCKS5Server(t, conn, "u", "p", 0x00, nil)
		}()

		specs, err := ParseUpstreams("tls+socks5://u:p@"+ln.Addr().String()+"?sni=proxy.test", "")
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		conn, err := specs[0].DialUpstreamConn(context.Background(), cliTLS, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer conn.Close()
		if _, err := specs[0].HandshakeTarget(conn, "1.1.1.1:443", 2*time.Second); err != nil {
			t.Fatalf("handshake: %v", err)
		}
	})
}
