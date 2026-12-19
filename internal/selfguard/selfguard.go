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

	mu sync.RWMutex
	ls []listener
}

// New returns a Guard over the store. prefix is the admin prefix; separate
// says the admin has its own listener.
func New(st *store.Store, prefix string, separate bool) *Guard {
	return &Guard{st: st, prefix: strings.TrimRight(prefix, "/"), separate: separate}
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
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	for _, l := range g.ls {
		if l.port != port || !l.reaches(ip) {
			continue
		}
		if l.admin {
			return reach{own: true, admin: true}
		}
		// The prefix is the admin's on every listener: with an admin of its
		// own it is only an unmatched path here, but no receiver belongs there.
		if g.prefix != "" && (path == g.prefix || strings.HasPrefix(path, g.prefix+"/")) {
			return reach{own: true, admin: true}
		}
		return reach{own: true, path: path}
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
// the address written in the URL: an IP literal or localhost; other names are
// judged when the forward is sent.
func (g *Guard) CheckReceiver(ctx context.Context, self string, f *emulate.Forward, pending map[string]*emulate.Forward) error {
	if g == nil || f == nil {
		return nil
	}
	u, err := f.Target()
	if err != nil {
		return nil // the target policy words this
	}
	host, port := send.Endpoint(u)
	var ip netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		ip = a
	} else if isLocalhost(host) {
		ip = netip.MustParseAddr("127.0.0.1")
	} else {
		return nil
	}
	if err := g.judge(ctx, g.where(ip, port, u), self, pending); err != nil {
		return errors.New("receiver: " + err.Error())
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
// it would reach this process's admin or an endpoint with a receiver. The
// error wraps send.ErrLoop.
func (g *Guard) Dialed(ctx context.Context, a netip.Addr, u *url.URL) error {
	if g == nil {
		return nil
	}
	_, port := send.Endpoint(u)
	if err := g.judge(ctx, g.where(a, port, u), "", nil); err != nil {
		return fmt.Errorf("%w: %s", send.ErrLoop, err)
	}
	return nil
}
