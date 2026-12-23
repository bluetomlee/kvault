package main

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Front is the agent-facing listener. It parses untrusted input and holds
// the CA key, but no master key: every decision and every secret operation
// goes through Backend. It accepts three kinds of request:
//
//	CONNECT host:443      HTTPS proxy. Hosts with a bound secret are
//	                      intercepted; others are tunnelled untouched when
//	                      passthrough is on.
//	GET http://host/...   Plain HTTP proxy. Never carries a secret.
//	/gw/<host>/<path>     Gateway. For SDKs that take a base URL; the agent
//	                      token goes where the API key normally would.
type Front struct {
	Backend Backend
	CA      *CA
	// AllowPrivate lets passthrough reach loopback, private and link-local
	// addresses. Off by default: otherwise any agent token would turn
	// kvault into a way to reach the host's own network.
	AllowPrivate bool
	Transport    http.RoundTripper // plain-HTTP passthrough only

	ln   *chanListener
	mitm *http.Server
	hs   chan struct{} // bounds handshakes in progress

	hsMu   sync.Mutex
	hsEach map[string]int // handshakes in progress, per token
}

type mitmInfo struct{ token, hostport string }
type mitmKey struct{}

type mitmConn struct {
	net.Conn
	info mitmInfo
}

type chanListener struct {
	ch   chan net.Conn
	done chan struct{}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { close(l.done); return nil }
func (l *chanListener) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)} }

// internalIP reports addresses passthrough must not reach.
var internalNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4",
		"64:ff9b::/96", "64:ff9b:1::/48", // NAT64 reaches IPv4 space
	} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

func internalIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	for _, n := range internalNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// dial opens a passthrough connection. The address is checked after DNS
// resolution, at connect time, so a name that resolves inward is refused
// just like a literal.
func (f *Front) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, Control: func(_, address string, _ syscall.RawConn) error {
		if f.AllowPrivate {
			return nil
		}
		host, _, _ := net.SplitHostPort(address)
		if ip := net.ParseIP(host); ip == nil || internalIP(ip) {
			return errors.New("destination is an internal address")
		}
		return nil
	}}
	return d.DialContext(ctx, network, addr)
}

const (
	tunnelIdle     = 10 * time.Minute
	maxHeaderBytes = 64 << 10
	maxConns       = 4096 // connections the listener holds at once
	maxHandshakes  = 256  // intercepted connections still shaking hands
	handshakesEach = 64   // of which for one token
)

// maxConnsPerIP is how many connections one address may hold. Raise it
// with --max-conns-per-ip when many agents share an address (a NAT, a busy
// build host).
var maxConnsPerIP = 128

// limitListener refuses connections beyond a total and a per-address
// count. Without it, one machine that opens sockets and says nothing can
// use up every file descriptor the process has.
type limitListener struct {
	net.Listener
	mu    sync.Mutex
	total int
	perIP map[string]int
}

func newLimitListener(l net.Listener) net.Listener {
	return &limitListener{Listener: l, perIP: map[string]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		l.mu.Lock()
		ok := l.total < maxConns && l.perIP[ip] < maxConnsPerIP
		if ok {
			l.total++
			l.perIP[ip]++
		}
		l.mu.Unlock()
		if !ok {
			c.Close()
			continue
		}
		return &limitedConn{Conn: c, release: func() {
			l.mu.Lock()
			l.total--
			if l.perIP[ip]--; l.perIP[ip] <= 0 {
				delete(l.perIP, ip)
			}
			l.mu.Unlock()
		}}, nil
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// pipe copies both ways and closes both ends once either goes quiet for
// tunnelIdle or fails.
func pipe(a, b net.Conn) {
	cp := func(dst, src net.Conn) {
		buf := make([]byte, 32<<10)
		for {
			src.SetReadDeadline(time.Now().Add(tunnelIdle))
			n, err := src.Read(buf)
			if n > 0 {
				if _, werr := dst.Write(buf[:n]); werr != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		dst.Close()
		src.Close()
	}
	go cp(a, b)
	go cp(b, a)
}

func NewFront(b Backend, ca *CA) *Front {
	f := &Front{
		Backend: b, CA: ca,
		ln: &chanListener{ch: make(chan net.Conn), done: make(chan struct{})},
		hs: make(chan struct{}, maxHandshakes),
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = f.dial
	f.Transport = tr
	f.mitm = &http.Server{
		Handler:           http.HandlerFunc(f.serveMITM),
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    maxHeaderBytes,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if mc, ok := c.(*mitmConn); ok {
				return context.WithValue(ctx, mitmKey{}, mc.info)
			}
			return ctx
		},
	}
	go f.mitm.Serve(f.ln)
	return f
}

func (f *Front) Close() { f.mitm.Close() }

func (f *Front) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodConnect:
		f.handleConnect(w, r)
	case r.URL.IsAbs():
		f.handlePlain(w, r)
	case strings.HasPrefix(r.URL.Path, "/gw/"):
		f.handleGateway(w, r)
	case r.URL.Path == "/app" || strings.HasPrefix(r.URL.Path, "/v1/") || strings.HasPrefix(r.URL.Path, "/auth/") || strings.HasPrefix(r.URL.Path, "/static/"):
		f.Backend.API(w, r, r.RemoteAddr)
	case r.URL.Path == "/ca.pem":
		secureHeaders(w)
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Write(f.CA.PEM())
	case r.URL.Path == "/healthz":
		secureHeaders(w)
		io.WriteString(w, "ok\n")
	default:
		secureHeaders(w)
		http.NotFound(w, r)
	}
}

func proxyToken(r *http.Request) string {
	const p = "Basic "
	v := r.Header.Get("Proxy-Authorization")
	if !strings.HasPrefix(v, p) {
		return ""
	}
	b, err := base64.StdEncoding.DecodeString(v[len(p):])
	if err != nil {
		return ""
	}
	user, pass, _ := strings.Cut(string(b), ":")
	if strings.HasPrefix(pass, tokenPrefix) {
		return pass
	}
	return user
}

func bearer(r *http.Request) string {
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
}

func refuse(w http.ResponseWriter, v Verdict) {
	if v.Action == "auth" {
		w.Header().Set("Proxy-Authenticate", `Basic realm="kvault"`)
		http.Error(w, "kvault: missing or invalid agent token", http.StatusProxyAuthRequired)
		return
	}
	http.Error(w, "kvault: host is not bound to any secret this agent may use", http.StatusForbidden)
}

func (f *Front) handleConnect(w http.ResponseWriter, r *http.Request) {
	hostport := withPort(r.Host)
	token := proxyToken(r)
	v := f.Backend.Check(Caller{token, r.RemoteAddr}, hostport, "connect")
	if v.Action != "tunnel" && v.Action != "intercept" {
		refuse(w, v)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "kvault: connection cannot be hijacked", http.StatusInternalServerError)
		return
	}
	if v.Action == "tunnel" {
		up, err := f.dial(r.Context(), "tcp", hostport)
		if err != nil {
			f.Backend.Note(Caller{token, r.RemoteAddr}, "tunnel", "CONNECT", hostport, "", "deny", "tunnel not opened: "+clip(err.Error(), 200))
			http.Error(w, "kvault: upstream unreachable or not allowed", http.StatusBadGateway)
			return
		}
		conn, _, err := hj.Hijack()
		if err != nil {
			up.Close()
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		pipe(conn, up)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	host, _, _ := net.SplitHostPort(hostport)
	tc := tls.Server(conn, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return f.CA.Leaf(host)
		},
	})
	// A CONNECT that is never followed by a TLS hello costs a goroutine and
	// a socket until the handshake deadline: bound how many one token, and
	// everyone together, can have in that state.
	key := hashToken(token)
	f.hsMu.Lock()
	if f.hsEach == nil {
		f.hsEach = map[string]int{}
	}
	over := f.hsEach[key] >= handshakesEach
	if !over {
		f.hsEach[key]++
	}
	f.hsMu.Unlock()
	done := func() {
		f.hsMu.Lock()
		if f.hsEach[key]--; f.hsEach[key] <= 0 {
			delete(f.hsEach, key)
		}
		f.hsMu.Unlock()
	}
	if over {
		conn.Close()
		return
	}
	select {
	case f.hs <- struct{}{}:
	default:
		done()
		conn.Close()
		return
	}
	go func() {
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		err := tc.Handshake()
		<-f.hs
		done()
		if err != nil {
			conn.Close()
			return
		}
		conn.SetDeadline(time.Time{})
		select {
		case f.ln.ch <- &mitmConn{Conn: tc, info: mitmInfo{token: token, hostport: hostport}}:
		case <-f.ln.done:
			conn.Close()
		}
	}()
}

// serveMITM handles requests read from an intercepted TLS connection. The
// destination is fixed by the CONNECT target, never by the Host header, and
// the token is checked again on every request so revocation is immediate.
func (f *Front) serveMITM(w http.ResponseWriter, r *http.Request) {
	info, _ := r.Context().Value(mitmKey{}).(mitmInfo)
	r.URL.Scheme, r.URL.Host = "https", displayHost(info.hostport)
	f.Backend.Forward(w, r, Caller{info.token, r.RemoteAddr}, info.hostport, "mitm")
}

func (f *Front) handleGateway(w http.ResponseWriter, r *http.Request) {
	host, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/gw/"), "/")
	u, err := url.Parse("https://" + host + "/" + rest)
	if err != nil || host == "" || u.Host != host || u.User != nil {
		http.Error(w, "kvault: malformed gateway path, want /gw/<host>/<path>", http.StatusBadRequest)
		return
	}
	// The agent token sits wherever the SDK puts its API key.
	token := ""
	for k, vals := range r.Header {
		for _, v := range vals {
			if t := v[strings.LastIndex(v, " ")+1:]; strings.HasPrefix(t, tokenPrefix) {
				token = t
				r.Header.Del(k)
			}
		}
	}
	u.RawQuery = r.URL.RawQuery
	r.URL = u
	f.Backend.Forward(w, r, Caller{token, r.RemoteAddr}, withPort(host), "gateway")
}

func (f *Front) handlePlain(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Host
	if _, _, err := net.SplitHostPort(host); err != nil {
		host = net.JoinHostPort(host, "80")
	}
	v := f.Backend.Check(Caller{proxyToken(r), r.RemoteAddr}, host, "http")
	if v.Action == "auth" {
		refuse(w, v)
		return
	}
	if v.Action != "tunnel" || r.URL.Scheme != "http" {
		http.Error(w, "kvault: plain HTTP proxying is not allowed here", http.StatusForbidden)
		return
	}
	for _, vals := range r.Header {
		for _, val := range vals {
			if strings.Contains(val, "{{kvault:") {
				http.Error(w, "kvault: secrets are never sent over plain HTTP", http.StatusForbidden)
				return
			}
		}
	}
	// Plain HTTP carries no secret, but which internal URLs something asks
	// for is still part of what it did.
	f.Backend.Note(Caller{proxyToken(r), r.RemoteAddr}, "http", r.Method, host, clip(r.URL.Path, 512), "allow", "")
	relay(f.Transport, w, r, nil, false, nil, nil, func(int, string) error { return nil })
}
