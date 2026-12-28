package main

import (
	"context"
	"net"
	"net/netip"
	"strings"

	"github.com/petroladkin/hookwitness/internal/send"
)

// testResolveEnv names the tests' seam below.
const testResolveEnv = "HOOKWITNESS_TEST_RESOLVE"

// testResolver is the resolver forwards use when HOOKWITNESS_TEST_RESOLVE
// (name=address[,name=address...]) is set: the tests' seam for names that
// must reach this process without DNS. Only names under .test, which no real
// host has (RFC 6761), are taken; every other name in it is ignored and goes
// to the system's resolver. nil when nothing in it is taken. It is not a
// setting for users and is not documented as one.
func testResolver(spec string) send.Resolver {
	m := map[string][]netip.Addr{}
	for _, pair := range strings.Split(spec, ",") {
		name, addr, ok := strings.Cut(strings.TrimSpace(pair), "=")
		if !ok {
			continue
		}
		n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
		if a, err := netip.ParseAddr(strings.TrimSpace(addr)); err == nil && strings.HasSuffix(n, ".test") {
			m[n] = append(m[n], a)
		}
	}
	if len(m) == 0 {
		return nil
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
