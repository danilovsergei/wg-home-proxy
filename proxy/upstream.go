package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type UpstreamProtocol string

const (
	ProtoHTTP   UpstreamProtocol = "http"
	ProtoSOCKS5 UpstreamProtocol = "socks5"
)

type UpstreamSpec struct {
	Protocol   UpstreamProtocol
	UseTLS     bool
	Addr       string
	Host       string
	ServerName string
	Username   string
	Password   string
	scheme     string
}

func ParseUpstreams(raw, defaultAuth string) ([]UpstreamSpec, error) {
	defUser, defPass, err := splitCreds(strings.TrimSpace(defaultAuth))
	if err != nil {
		return nil, fmt.Errorf("default auth: %w", err)
	}

	var specs []UpstreamSpec
	for idx, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		spec, err := parseOneUpstream(entry, defUser, defPass)
		if err != nil {
			return nil, fmt.Errorf("upstream #%d (%s): %w", idx+1, redactRawUpstream(entry), err)
		}
		specs = append(specs, spec)
	}
	if len(specs) == 0 {
		return nil, errors.New("no upstreams configured")
	}
	return specs, nil
}

// redactRawUpstream strips any userinfo segment before logging malformed URLs.
func redactRawUpstream(raw string) string {
	schemeEnd := strings.Index(raw, "://")
	if schemeEnd < 0 {
		if at := strings.LastIndex(raw, "@"); at >= 0 {
			return "***@" + raw[at+1:]
		}
		return "<malformed>"
	}
	prefix := raw[:schemeEnd+3]
	rest := raw[schemeEnd+3:]
	pathStart := strings.IndexAny(rest, "/?#")
	authority := rest
	suffix := ""
	if pathStart >= 0 {
		authority = rest[:pathStart]
		suffix = rest[pathStart:]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = "***@" + authority[at+1:]
	}
	return prefix + authority + suffix
}

func splitCreds(raw string) (string, string, error) {
	if raw == "" {
		return "", "", nil
	}
	user, pass, ok := strings.Cut(raw, ":")
	if !ok {
		return "", "", errors.New("must be in user:pass format")
	}
	return user, pass, nil
}

func parseOneUpstream(raw, defUser, defPass string) (UpstreamSpec, error) {
	u, err := url.Parse(raw)
	if err != nil {
		// Unwrap *url.Error so raw userinfo is never echoed in error strings.
		var ue *url.Error
		if errors.As(err, &ue) {
			return UpstreamSpec{}, fmt.Errorf("invalid URL: %s", ue.Err.Error())
		}
		return UpstreamSpec{}, errors.New("invalid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	var (
		proto       UpstreamProtocol
		useTLS      bool
		defaultPort string
	)
	switch scheme {
	case "http":
		proto, useTLS, defaultPort = ProtoHTTP, false, "80"
	case "https", "tls+http":
		proto, useTLS, defaultPort = ProtoHTTP, true, "443"
	case "socks5":
		proto, useTLS, defaultPort = ProtoSOCKS5, false, "1080"
	case "tls+socks5":
		proto, useTLS, defaultPort = ProtoSOCKS5, true, "1080"
	default:
		return UpstreamSpec{}, fmt.Errorf("unsupported scheme %q (expected http, https, tls+http, socks5, or tls+socks5)", u.Scheme)
	}

	host := u.Hostname()
	if host == "" {
		return UpstreamSpec{}, errors.New("missing host")
	}
	port := u.Port()
	if port == "" {
		port = defaultPort
	} else if pn, err := strconv.Atoi(port); err != nil || pn < 1 || pn > 65535 {
		return UpstreamSpec{}, fmt.Errorf("invalid port %q", port)
	}
	addr := net.JoinHostPort(host, port)

	serverName := host
	if sni := strings.TrimSpace(u.Query().Get("sni")); sni != "" {
		serverName = sni
	}

	user, pass := defUser, defPass
	if u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}

	return UpstreamSpec{
		Protocol:   proto,
		UseTLS:     useTLS,
		Addr:       addr,
		Host:       host,
		ServerName: serverName,
		Username:   user,
		Password:   pass,
		scheme:     scheme,
	}, nil
}

func (u UpstreamSpec) RedactedURL() string {
	scheme := u.scheme
	if scheme == "" {
		if u.Protocol == ProtoSOCKS5 {
			if u.UseTLS {
				scheme = "tls+socks5"
			} else {
				scheme = "socks5"
			}
		} else {
			if u.UseTLS {
				scheme = "https"
			} else {
				scheme = "http"
			}
		}
	}
	base := scheme + "://"
	if u.Username != "" || u.Password != "" {
		base += "***@"
	}
	base += u.Addr
	if u.UseTLS && u.ServerName != "" && u.ServerName != u.Host {
		base += "?sni=" + url.QueryEscape(u.ServerName)
	}
	return base
}

func (u UpstreamSpec) DialUpstreamConn(ctx context.Context, baseTLSCfg *tls.Config, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	raw, err := dialer.DialContext(ctx, "tcp", u.Addr)
	if err != nil {
		return nil, err
	}
	tuneTCP(raw)
	if !u.UseTLS {
		return raw, nil
	}

	var cfg *tls.Config
	if baseTLSCfg != nil {
		cfg = baseTLSCfg.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if u.ServerName != "" {
		cfg.ServerName = u.ServerName
	}
	tconn := tls.Client(raw, cfg)
	hsCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := tconn.HandshakeContext(hsCtx); err != nil {
		_ = tconn.Close()
		return nil, err
	}
	return tconn, nil
}

func (u UpstreamSpec) HandshakeTarget(conn net.Conn, target string, timeout time.Duration) (*bufio.Reader, error) {
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	switch u.Protocol {
	case ProtoHTTP:
		return u.handshakeHTTPConnect(conn, target)
	case ProtoSOCKS5:
		return u.handshakeSOCKS5(conn, target)
	default:
		return nil, fmt.Errorf("unsupported upstream protocol %q", u.Protocol)
	}
}

const (
	maxHTTPHeaderBytes = 64 * 1024
	maxHTTPHeaderLines = 128
)

func (u UpstreamSpec) handshakeHTTPConnect(conn net.Conn, target string) (*bufio.Reader, error) {
	if strings.ContainsAny(target, "\r\n") {
		return nil, fmt.Errorf("invalid target %q: contains CR/LF", target)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if u.Username != "" || u.Password != "" {
		token := base64.StdEncoding.EncodeToString([]byte(u.Username + ":" + u.Password))
		fmt.Fprintf(&sb, "Proxy-Authorization: Basic %s\r\n", token)
	}
	sb.WriteString("\r\n")
	if _, err := io.WriteString(conn, sb.String()); err != nil {
		return nil, err
	}

	br := bufio.NewReaderSize(conn, 4096)
	statusLine, err := readBoundedLine(br, maxHTTPHeaderBytes)
	if err != nil {
		return nil, err
	}
	totalBytes := len(statusLine)
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/1.") || fields[1] != "200" {
		return nil, fmt.Errorf("unexpected proxy status: %s", strings.TrimSpace(statusLine))
	}
	for lines := 0; lines < maxHTTPHeaderLines; lines++ {
		remaining := maxHTTPHeaderBytes - totalBytes
		if remaining <= 0 {
			return nil, errors.New("proxy response headers exceed size limit")
		}
		line, err := readBoundedLine(br, remaining)
		if err != nil {
			return nil, err
		}
		totalBytes += len(line)
		if line == "\r\n" || line == "\n" {
			return br, nil
		}
	}
	return nil, errors.New("proxy response exceeded maximum header lines")
}

func readBoundedLine(br *bufio.Reader, maxLen int) (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := br.ReadLine()
		if err != nil {
			return "", err
		}
		if len(buf)+len(frag) > maxLen {
			return "", errors.New("proxy response header line exceeds size limit")
		}
		buf = append(buf, frag...)
		if !isPrefix {
			return string(buf) + "\n", nil
		}
	}
}

func (u UpstreamSpec) handshakeSOCKS5(conn net.Conn, target string) (*bufio.Reader, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", target, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}

	hasAuth := u.Username != "" || u.Password != ""
	var greeting []byte
	if hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	} else {
		greeting = []byte{0x05, 0x01, 0x00}
	}
	if _, err := conn.Write(greeting); err != nil {
		return nil, err
	}

	choice := make([]byte, 2)
	if _, err := io.ReadFull(conn, choice); err != nil {
		return nil, err
	}
	if choice[0] != 0x05 {
		return nil, fmt.Errorf("unexpected SOCKS version %d", choice[0])
	}
	switch choice[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		if err := sendSOCKS5Auth(conn, u.Username, u.Password); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("SOCKS5 server rejected auth methods (method=0x%02x)", choice[1])
	}

	req := make([]byte, 0, 4+len(host)+2)
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("domain name too long for SOCKS5 (%d bytes)", len(host))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(port))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil {
		return nil, err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 CONNECT failed (rep=0x%02x)", rep[1])
	}

	// Drain bound address + port so the stream is aligned at application payload.
	var skip int
	switch rep[3] {
	case 0x01:
		skip = 4 + 2
	case 0x04:
		skip = 16 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return nil, err
		}
		skip = int(l[0]) + 2
	default:
		return nil, fmt.Errorf("unexpected SOCKS5 atyp 0x%02x", rep[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skip)); err != nil {
		return nil, err
	}
	return nil, nil
}

func sendSOCKS5Auth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 {
		return errors.New("SOCKS5 credentials exceed 255 bytes")
	}
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 0x01, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	if _, err := conn.Write(buf); err != nil {
		return err
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return err
	}
	if resp[0] != 0x01 || resp[1] != 0x00 {
		return fmt.Errorf("SOCKS5 authentication failed (ver=0x%02x status=0x%02x)", resp[0], resp[1])
	}
	return nil
}

func tuneTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}
}
