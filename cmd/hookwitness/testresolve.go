package main

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/petroladkin/hookwitness/internal/send"
)

// testResolver is the resolver forwards use when HOOKWITNESS_TEST_RESOLVE
// (name=address[,name=address...]) is set: the tests' seam for names that
// must reach this process without DNS. Other names go to the system's
// resolver. It is not a setting for users and is not documented as one.
func testResolver(spec string) send.Resolver {
	if strings.TrimSpace(spec) == "" {
		return nil
	}
	m := map[string][]netip.Addr{}
	for _, pair := range strings.Split(spec, ",") {
		name, addr, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil {
			n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
			m[n] = append(m[n], a)
		}
	}
	return mapResolver(m)
}

type mapResolver map[string][]netip.Addr

func (m mapResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if a, ok := m[strings.ToLower(strings.TrimSuffix(host, "."))]; ok {
		return a, nil
	}
	return net.DefaultResolver.LookupNetIP(ctx, network, host)
}
