// Package selfguard keeps a recorder's forward from reaching this server's
// own admin or an endpoint that forwards itself: a receiver there is a loop
// (or opens the admin to catch-URL users). It judges a receiver at save
// (by the address written in the URL) and a forward at send time (by the
// address dialled), against this process's listeners.
package selfguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/petroladkin/hookwitness/internal/emulate"
	"github.com/petroladkin/hookwitness/internal/send"
	"github.com/petroladkin/hookwitness/internal/store"
)

type listener struct {
	ip    netip.Addr
	port  int
	admin bool // the admin's own listener
}

// Guard knows the process's listeners and the endpoints' receivers. A nil
// Guard judges nothing.
type Guard struct {
	st       *store.Store
	prefix   string
	separate bool

	public, adminURL *url.URL // the server's external origins; nil when not set

	mu sync.RWMutex
	ls []listener
}

// New returns a Guard over the store. prefix is the admin prefix; separate
// says the admin has its own listener.
func New(st *store.Store, prefix string, separate bool) *Guard {
	return &Guard{st: st, prefix: strings.TrimRight(prefix, "/"), separate: separate}
}

// Origins tells the Guard the server's external addresses, -public-url and
// -admin-url ("" when not set), before it is used: a receiver written with
// one of them is this server too, reached through a proxy or a tunnel.
func (g *Guard) Origins(public, admin string) {
	if g == nil {
		return
	}
	g.public, g.adminURL = parseOrigin(public), parseOrigin(admin)
}

func parseOrigin(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return nil
	}
	return u
}

// sameOrigin reports whether u has the scheme, host and port of o.
func sameOrigin(o, u *url.URL) bool {
	if o == nil || !strings.EqualFold(o.Scheme, u.Scheme) {
		return false
	}
	oh, op := send.Endpoint(o)
	uh, up := send.Endpoint(u)
	return op == up && strings.EqualFold(strings.TrimSuffix(oh, "."), strings.TrimSuffix(uh, "."))
}

// Listen tells the Guard the catch listener's address and the admin's own
// (empty when it shares the catch listener): as configured before the
// listeners exist, as bound after. Port 0 is ignored.
func (g *Guard) Listen(catch, admin string) {
	if g == nil {
		return
	}
	var ls []listener
	if l, ok := parseListener(catch, false); ok {
		ls = append(ls, l)
	}
	if admin != "" {
		if l, ok := parseListener(admin, true); ok {
			ls = append(ls, l)
		}
	}
	g.mu.Lock()
	g.ls = ls
	g.mu.Unlock()
}

func parseListener(addr string, admin bool) (listener, bool) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		return listener{}, false
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port <= 0 {
		return listener{}, false
	}
	l := listener{port: port, admin: admin}
	switch ip, err := netip.ParseAddr(host); {
	case err == nil:
		l.ip = ip.Unmap().WithZone("")
	case host == "" || !isLocalhost(host):
		l.ip = netip.IPv6Unspecified() // a name or nothing: take every address
	default:
		l.ip = netip.MustParseAddr("127.0.0.1")
	}
	return l, true
}

func isLocalhost(host string) bool {
	return strings.EqualFold(strings.TrimSuffix(host, "."), "localhost")
}

// reaches reports whether a connection to ip on the listener's port is this
// listener's.
func (l listener) reaches(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	switch {
	case ip.IsUnspecified():
		return true
	case l.ip.IsUnspecified():
		return ip.IsLoopback() || isLocalAddr(ip)
	case ip == l.ip:
		return true
	}
	return ip.IsLoopback() && l.ip.IsLoopback()
}

func isLocalAddr(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if x, ok := netip.AddrFromSlice(n.IP); ok && x.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

// what a target address and path reach.
type reach struct {
	own   bool
	admin bool   // the admin
	path  string // an endpoint's path, when not the admin
}

func (g *Guard) where(ip netip.Addr, port int, u *url.URL) reach {
	g.mu.RLock()
	defer g.mu.RUnlock()
	path := pathOf(u)
	for _, l := range g.ls {
		if l.port != port || !l.reaches(ip) {
			continue
		}
		if l.admin {
			return reach{own: true, admin: true}
		}
		return g.caught(path)
	}
	return reach{}
}

func pathOf(u *url.URL) string {
	if p := u.EscapedPath(); p != "" {
		return p
	}
	return "/"
}

// caught is what a path on the catch listener reaches. The prefix is the
// admin's on every listener: with an admin of its own it is only an unmatched
// path here, but no receiver belongs there.
func (g *Guard) caught(path string) reach {
	if g.prefix != "" && (path == g.prefix || strings.HasPrefix(path, g.prefix+"/")) {
		return reach{own: true, admin: true}
	}
	return reach{own: true, path: path}
}

// external is what u reaches when it is written with the server's external
// address. Endpoint paths are appended to -public-url, so its own path is
// taken off first; what lies beside that path is not this server's.
func (g *Guard) external(u *url.URL) reach {
	path := pathOf(u)
	if sameOrigin(g.public, u) {
		base := strings.TrimRight(g.public.EscapedPath(), "/")
		if rest, ok := strings.CutPrefix(path, base); ok && (rest == "" || rest[0] == '/') {
			if rest == "" {
				rest = "/"
			}
			return g.caught(rest)
		}
	}
	if sameOrigin(g.adminURL, u) {
		if g.separate {
			return reach{own: true, admin: true}
		}
		return g.caught(path)
	}
	return reach{}
}

// forwards reports whether the endpoint at path has a receiver; pending, when
// it has the path, says what a file about to be imported gives it.
func (g *Guard) forwards(ctx context.Context, path string, pending map[string]*emulate.Forward) (bool, error) {
	if f, ok := pending[path]; ok {
		return f != nil, nil
	}
	if g.st == nil {
		return false, nil
	}
	_, cfg, _, err := g.st.EndpointByPath(ctx, path)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	c, err := emulate.Parse(cfg)
	if err != nil {
		return false, nil
	}
	return c.Forward != nil, nil
}

// judge refuses a reach that is the admin, the endpoint self, or an
// endpoint with a receiver.
func (g *Guard) judge(ctx context.Context, r reach, self string, pending map[string]*emulate.Forward) error {
	switch {
	case !r.own:
		return nil
	case r.admin:
		return errors.New("that address is this server's admin: a forward there would reach the admin and loop back into it")
	case self != "" && r.path == self:
		return errors.New("that is the endpoint itself: a forward to itself is a loop")
	}
	has, err := g.forwards(ctx, r.path, pending)
	if err != nil {
		return fmt.Errorf("cannot tell whether %s forwards: %w", r.path, err)
	}
	if has {
		return fmt.Errorf("%s is an endpoint of this server that has a receiver too: a forward through it is a loop (point the receiver at an endpoint without one)", r.path)
	}
	return nil
}

// CheckReceiver refuses, at save, a receiver that is this server's admin,
// the endpoint at self itself, or an endpoint of this server that has a
// receiver (pending: what a file being imported gives each path). It looks at
// the address written in the URL: the server's external addresses (Origins),
// an IP literal or localhost; other names are judged when the forward is sent.
func (g *Guard) CheckReceiver(ctx context.Context, self string, f *emulate.Forward, pending map[string]*emulate.Forward) error {
	if g == nil || f == nil {
		return nil
	}
	u, err := f.Target()
	if err != nil {
		return nil // the target policy words this
	}
	host, port := send.Endpoint(u)
	at := []reach{g.external(u)}
	if a, err := netip.ParseAddr(host); err == nil {
		at = append(at, g.where(a, port, u))
	} else if isLocalhost(host) {
		at = append(at, g.where(netip.MustParseAddr("127.0.0.1"), port, u))
	}
	for _, r := range at {
		if err := g.judge(ctx, r, self, pending); err != nil {
			return errors.New("receiver: " + err.Error())
		}
	}
	return nil
}

// CheckFile is CheckReceiver for every receiver of a setup file, by path.
func (g *Guard) CheckFile(ctx context.Context, receivers map[string]*emulate.Forward) error {
	if g == nil {
		return nil
	}
	for path, f := range receivers {
		if err := g.CheckReceiver(ctx, path, f, receivers); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	return nil
}

// Dialed refuses, at send time, a connection to a as the receiver at u when
// it would reach this process's admin or an endpoint with a receiver, or u is
// written with the server's external address and names one. The
// error wraps send.ErrLoop.
func (g *Guard) Dialed(ctx context.Context, a netip.Addr, u *url.URL) error {
	if g == nil {
		return nil
	}
	_, port := send.Endpoint(u)
	// The external address too: an endpoint moved, or a receiver saved before
	// -public-url was set, was not judged at save.
	for _, r := range []reach{g.external(u), g.where(a, port, u)} {
		if err := g.judge(ctx, r, "", nil); err != nil {
			return fmt.Errorf("%w: %s", send.ErrLoop, err)
		}
	}
	return nil
}
