package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	Upstreams        []UpstreamSpec
	PoolPerIP        int
	MaxAge           time.Duration
	CheckInterval    time.Duration
	CheckTarget      string
	Verbose          bool
	TLSConfig        *tls.Config
	DialTimeout      time.Duration
	HandshakeTimeout time.Duration
	PruneInterval    time.Duration
}

type pooledConn struct {
	conn      net.Conn
	createdAt time.Time
}

const halfCloseDrainTimeout = 30 * time.Second

type upstreamState struct {
	spec      UpstreamSpec
	mu        sync.Mutex
	healthy   bool
	healthGen uint64
	failCount int32
	pool      chan pooledConn
	dialSem   chan struct{}
	refillCh  chan struct{}
}

func (u *upstreamState) isHealthy() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.healthy
}

func (u *upstreamState) healthSnapshot() (bool, uint64) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.healthy, u.healthGen
}

func (u *upstreamState) markHealthy() bool {
	u.mu.Lock()
	was := u.healthy
	u.healthy = true
	u.failCount = 0
	u.healthGen++
	u.mu.Unlock()
	return was
}

func (u *upstreamState) markUnhealthy() bool {
	u.mu.Lock()
	was := u.healthy
	u.healthy = false
	u.failCount = 0
	u.healthGen++
	u.mu.Unlock()
	if was {
		u.drainPool()
	}
	return was
}

// recordDialFailure increments failCount only if gen matches the current healthGen.
// Returns (disabled, fails).
func (u *upstreamState) recordDialFailure(gen uint64) (bool, int32) {
	u.mu.Lock()
	if !u.healthy || u.healthGen != gen {
		u.mu.Unlock()
		return false, 0
	}
	u.failCount++
	fails := u.failCount
	if fails < 2 {
		u.mu.Unlock()
		return false, fails
	}
	u.healthy = false
	u.failCount = 0
	u.healthGen++
	u.mu.Unlock()
	u.drainPool()
	return true, fails
}

func (u *upstreamState) resetFailCount(gen uint64) {
	u.mu.Lock()
	if u.healthy && u.healthGen == gen {
		u.failCount = 0
	}
	u.mu.Unlock()
}

func (u *upstreamState) drainPool() {
	for {
		select {
		case pc := <-u.pool:
			_ = pc.conn.Close()
		default:
			return
		}
	}
}

type PoolProxy struct {
	cfg     Config
	ups     []*upstreamState
	byAddr  map[string]*upstreamState
	tlsCfg  *tls.Config
	rr      atomic.Uint64
	bufPool sync.Pool

	ctx       context.Context
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	startOnce sync.Once
	closeOnce sync.Once
}

func NewPoolProxy(cfg Config) (*PoolProxy, error) {
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("at least one upstream is required")
	}
	if cfg.PoolPerIP < 0 {
		cfg.PoolPerIP = 0
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 40 * time.Second
	}
	if cfg.CheckInterval <= 0 {
		cfg.CheckInterval = 30 * time.Second
	}
	if cfg.CheckTarget == "" {
		cfg.CheckTarget = "1.1.1.1:443"
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 5 * time.Second
	}
	if cfg.HandshakeTimeout <= 0 {
		cfg.HandshakeTimeout = 8 * time.Second
	}
	if cfg.PruneInterval <= 0 {
		cfg.PruneInterval = 5 * time.Second
	}

	tlsCfg := cfg.TLSConfig
	if tlsCfg == nil {
		tlsCfg = &tls.Config{
			ClientSessionCache: tls.NewLRUClientSessionCache(128),
		}
	} else {
		tlsCfg = tlsCfg.Clone()
		if tlsCfg.ClientSessionCache == nil {
			tlsCfg.ClientSessionCache = tls.NewLRUClientSessionCache(128)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	ups := make([]*upstreamState, 0, len(cfg.Upstreams))
	byAddr := make(map[string]*upstreamState, len(cfg.Upstreams))
	for _, spec := range cfg.Upstreams {
		dialCap := cfg.PoolPerIP
		if dialCap > 4 {
			dialCap = 4
		}
		if dialCap < 1 {
			dialCap = 1
		}
		st := &upstreamState{
			spec:     spec,
			pool:     make(chan pooledConn, cfg.PoolPerIP),
			dialSem:  make(chan struct{}, dialCap),
			refillCh: make(chan struct{}, 1),
		}
		ups = append(ups, st)
		byAddr[spec.Addr] = st
	}

	return &PoolProxy{
		cfg:    cfg,
		ups:    ups,
		byAddr: byAddr,
		tlsCfg: tlsCfg,
		ctx:    ctx,
		cancel: cancel,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, 32*1024)
				return &b
			},
		},
	}, nil
}

func (p *PoolProxy) Start() {
	p.startOnce.Do(func() {
		for _, u := range p.ups {
			p.wg.Add(3)
			go p.initUpstream(u)
			go p.healthLoop(u)
			go p.poolLoop(u)
		}
	})
}

func (p *PoolProxy) Close() {
	p.closeOnce.Do(func() {
		p.cancel()
		p.wg.Wait()
		for _, u := range p.ups {
			u.drainPool()
		}
	})
}

func (p *PoolProxy) PoolLen(addr string) int {
	if u, ok := p.byAddr[addr]; ok {
		return len(u.pool)
	}
	return 0
}

func (p *PoolProxy) IsHealthy(addr string) bool {
	if u, ok := p.byAddr[addr]; ok {
		return u.isHealthy()
	}
	return false
}

func (p *PoolProxy) initUpstream(u *upstreamState) {
	defer p.wg.Done()
	p.checkUpstream(u)
	if u.isHealthy() {
		p.refillUpstream(u)
	}
}

func (p *PoolProxy) healthLoop(u *upstreamState) {
	defer p.wg.Done()
	ticker := time.NewTicker(p.cfg.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
			p.checkUpstream(u)
		}
	}
}

func (p *PoolProxy) poolLoop(u *upstreamState) {
	defer p.wg.Done()
	ticker := time.NewTicker(p.cfg.PruneInterval)
	defer ticker.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-ticker.C:
		case <-u.refillCh:
		}
		p.pruneExpired(u)
		if u.isHealthy() {
			p.refillUpstream(u)
		}
	}
}

func (p *PoolProxy) checkUpstream(u *upstreamState) {
	if p.ctx.Err() != nil {
		return
	}
	t0 := time.Now()
	conn, err := u.spec.DialUpstreamConn(p.ctx, p.tlsCfg, p.cfg.DialTimeout)
	if err != nil {
		p.markCheckFail(u, err)
		return
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(p.ctx, func() { _ = conn.Close() })
	defer stopCancel()

	if _, err := u.spec.HandshakeTarget(conn, p.cfg.CheckTarget, p.cfg.HandshakeTimeout); err != nil {
		p.markCheckFail(u, err)
		return
	}

	rtt := time.Since(t0).Milliseconds()
	wasHealthy := u.markHealthy()
	if !wasHealthy {
		log.Printf("[health] %s DISABLED -> ENABLED (probe=%dms)", u.spec.RedactedURL(), rtt)
		p.triggerRefill(u)
	} else {
		log.Printf("[check] %s OK (probe=%dms, pooled=%d/%d)", u.spec.RedactedURL(), rtt, len(u.pool), p.cfg.PoolPerIP)
	}
}

func (p *PoolProxy) markCheckFail(u *upstreamState, err error) {
	wasHealthy := u.markUnhealthy()
	if p.ctx.Err() != nil {
		return
	}
	if wasHealthy {
		log.Printf("[health] %s ENABLED -> DISABLED: %v", u.spec.RedactedURL(), err)
	} else {
		log.Printf("[check] %s FAILED: %v", u.spec.RedactedURL(), err)
	}
}

func (p *PoolProxy) triggerRefill(u *upstreamState) {
	select {
	case u.refillCh <- struct{}{}:
	default:
	}
}

func (p *PoolProxy) pruneExpired(u *upstreamState) {
	if p.cfg.PoolPerIP == 0 {
		return
	}
	keep := make([]pooledConn, 0, p.cfg.PoolPerIP)
	for {
		select {
		case pc := <-u.pool:
			if time.Since(pc.createdAt) > p.cfg.MaxAge {
				_ = pc.conn.Close()
			} else {
				keep = append(keep, pc)
			}
		default:
			for _, pc := range keep {
				select {
				case u.pool <- pc:
				default:
					_ = pc.conn.Close()
				}
			}
			return
		}
	}
}

func (p *PoolProxy) refillUpstream(u *upstreamState) {
	if p.cfg.PoolPerIP == 0 {
		return
	}
	need := p.cfg.PoolPerIP - len(u.pool)
	for i := 0; i < need; i++ {
		healthy, gen := u.healthSnapshot()
		if p.ctx.Err() != nil || !healthy {
			return
		}
		select {
		case u.dialSem <- struct{}{}:
		default:
			return
		}
		p.wg.Add(1)
		go func(startGen uint64) {
			defer p.wg.Done()
			defer func() { <-u.dialSem }()
			stillHealthy, curGen := u.healthSnapshot()
			if p.ctx.Err() != nil || !stillHealthy || curGen != startGen || len(u.pool) >= p.cfg.PoolPerIP {
				return
			}
			conn, err := u.spec.DialUpstreamConn(p.ctx, p.tlsCfg, p.cfg.DialTimeout)
			if err != nil {
				if p.ctx.Err() != nil {
					return
				}
				if disabled, fails := u.recordDialFailure(startGen); disabled {
					log.Printf("[health] %s ENABLED -> DISABLED (refill fails=%d): %v", u.spec.RedactedURL(), fails, err)
				}
				return
			}
			// Re-verify health and generation so a disabled upstream never receives a late socket.
			stillHealthy, curGen = u.healthSnapshot()
			if p.ctx.Err() != nil || !stillHealthy || curGen != startGen {
				_ = conn.Close()
				return
			}
			u.resetFailCount(startGen)
			select {
			case u.pool <- pooledConn{conn: conn, createdAt: time.Now()}:
			default:
				_ = conn.Close()
			}
		}(gen)
	}
}

func (p *PoolProxy) popValid(u *upstreamState) net.Conn {
	for {
		select {
		case pc := <-u.pool:
			p.triggerRefill(u)
			if time.Since(pc.createdAt) > p.cfg.MaxAge {
				_ = pc.conn.Close()
				continue
			}
			return pc.conn
		default:
			return nil
		}
	}
}

func (p *PoolProxy) acquireConn() (*upstreamState, net.Conn, bool, error) {
	n := len(p.ups)
	start := int((p.rr.Add(1) - 1) % uint64(n))

	for i := 0; i < n; i++ {
		u := p.ups[(start+i)%n]
		if !u.isHealthy() {
			continue
		}
		if c := p.popValid(u); c != nil {
			return u, c, true, nil
		}
	}

	for i := 0; i < n; i++ {
		u := p.ups[(start+i)%n]
		healthy, gen := u.healthSnapshot()
		if !healthy {
			continue
		}
		c, err := u.spec.DialUpstreamConn(p.ctx, p.tlsCfg, p.cfg.DialTimeout)
		if err != nil {
			if disabled, fails := u.recordDialFailure(gen); disabled {
				log.Printf("[health] %s ENABLED -> DISABLED (dial fails=%d): %v", u.spec.RedactedURL(), fails, err)
			}
			continue
		}
		u.resetFailCount(gen)
		return u, c, false, nil
	}

	return nil, nil, false, errors.New("no healthy upstream available")
}

func (p *PoolProxy) ProxyConn(client net.Conn, target string) error {
	defer client.Close()
	tuneTCP(client)

	t0 := time.Now()
	var (
		up      *upstreamState
		conn    net.Conn
		br      *bufio.Reader
		poolHit bool
		err     error
	)

	// Retry once if a pooled socket went stale before the upstream accepted the target.
	for attempt := 0; attempt < 2; attempt++ {
		up, conn, poolHit, err = p.acquireConn()
		if err != nil {
			return err
		}
		br, err = up.spec.HandshakeTarget(conn, target, p.cfg.HandshakeTimeout)
		if err == nil {
			break
		}
		_ = conn.Close()
		if !poolHit {
			return err
		}
		if p.cfg.Verbose {
			log.Printf("[redir] dst=%s via=%s stale pooled conn, retrying: %v", target, up.spec.RedactedURL(), err)
		}
	}
	if err != nil {
		return err
	}
	defer conn.Close()

	_ = conn.SetDeadline(time.Time{})
	_ = client.SetDeadline(time.Time{})

	if p.cfg.Verbose {
		mode := "miss"
		if poolHit {
			mode = "hit"
		}
		log.Printf("[redir] dst=%s via=%s pool=%s connect=%dms",
			target, up.spec.RedactedURL(), mode, time.Since(t0).Milliseconds())
	}

	if br != nil && br.Buffered() > 0 {
		extra := make([]byte, br.Buffered())
		if _, err := io.ReadFull(br, extra); err != nil {
			return err
		}
		_ = client.SetWriteDeadline(time.Now().Add(p.cfg.HandshakeTimeout))
		if _, err := client.Write(extra); err != nil {
			return err
		}
		_ = client.SetWriteDeadline(time.Time{})
	}

	p.relay(client, conn)
	return nil
}

func (p *PoolProxy) relay(client, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		bp := p.bufPool.Get().(*[]byte)
		defer p.bufPool.Put(bp)
		_, _ = io.CopyBuffer(upstream, client, *bp)
		closeWrite(upstream)
		_ = upstream.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	}()

	go func() {
		defer wg.Done()
		bp := p.bufPool.Get().(*[]byte)
		defer p.bufPool.Put(bp)
		_, _ = io.CopyBuffer(client, upstream, *bp)
		closeWrite(client)
		_ = client.SetReadDeadline(time.Now().Add(halfCloseDrainTimeout))
	}()

	wg.Wait()
}

type closeWriter interface {
	CloseWrite() error
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}
