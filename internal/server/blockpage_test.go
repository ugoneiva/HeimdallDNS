// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package server

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ugoneiva/HeimdallDNS/internal/cache"
	"github.com/ugoneiva/HeimdallDNS/internal/config"
	"github.com/ugoneiva/HeimdallDNS/internal/filter"
	"github.com/ugoneiva/HeimdallDNS/internal/upstream"
)

func redirectServer(t *testing.T) *Server {
	t.Helper()
	upAddr, _ := fakeUpstream(t)
	ups, _ := upstream.New(upstream.Options{Servers: []string{upAddr}, Timeout: time.Second})
	t.Cleanup(func() { ups.Close() })
	b := filter.NewBuilder()
	b.AddLine("||bloqueado.test^", false)
	mt := b.Build()
	srv := New(Options{
		Allowed: []netip.Prefix{netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("fd00::/8")},
		BlockMode: config.BlockNull, BlockTTL: 10, Cache: cache.New(cache.Options{Size: 10}), Upstream: ups,
		Filter: func() *filter.Matcher { return mt },
	})
	srv.SetProtection(Protection{FirefoxCanary: true})
	// Interfaces de mentira: Wi-Fi 192.168.50.2/24 e uma VPN 10.8.0.1/24.
	old := interfaceAddrs
	interfaceAddrs = func() ([]net.Addr, error) {
		return []net.Addr{
			&net.IPNet{IP: net.IPv4(10, 8, 0, 1), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.IPv4(192, 168, 50, 2), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("fd00:50::2"), Mask: net.CIDRMask(64, 128)},
		}, nil
	}
	resetInterfaceCache()
	t.Cleanup(func() { interfaceAddrs = old; resetInterfaceCache() })
	return srv
}

func ask(srv *Server, name string, qt uint16, client string) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, qt)
	return srv.answer(q, origin{client: netip.MustParseAddr(client), local: netip.IPv6Unspecified(), proto: "udp"})
}

func TestBlockRedirect(t *testing.T) {
	srv := redirectServer(t)

	// Desligado: o bloqueio de sempre (0.0.0.0).
	if r := ask(srv, "bloqueado.test.", dns.TypeA, "192.168.50.7"); r.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
		t.Fatalf("sem redirecionamento: %v", r.Answer)
	}

	srv.SetBlockRedirect(true)
	// A: o endereço do servidor na mesma rede do aparelho.
	r := ask(srv, "www.bloqueado.test.", dns.TypeA, "192.168.50.7")
	if a, ok := r.Answer[0].(*dns.A); !ok || a.A.String() != "192.168.50.2" || a.Hdr.Ttl != 10 {
		t.Errorf("A redirecionado = %v", r.Answer)
	}
	// Aparelho da VPN recebe o endereço da VPN.
	if r := ask(srv, "bloqueado.test.", dns.TypeA, "10.8.0.9"); r.Answer[0].(*dns.A).A.String() != "10.8.0.1" {
		t.Errorf("VPN: %v", r.Answer)
	}
	// AAAA de um aparelho IPv6 recebe o IPv6 do servidor; um aparelho só IPv4
	// recebe o :: de sempre (o navegador cai no A).
	if r := ask(srv, "bloqueado.test.", dns.TypeAAAA, "fd00:50::9"); r.Answer[0].(*dns.AAAA).AAAA.String() != "fd00:50::2" {
		t.Errorf("AAAA IPv6: %v", r.Answer)
	}
	if r := ask(srv, "bloqueado.test.", dns.TypeAAAA, "192.168.50.7"); r.Answer[0].(*dns.AAAA).AAAA.String() != "::" {
		t.Errorf("AAAA de aparelho IPv4: %v", r.Answer)
	}
	// Nome liberado não muda.
	if r := ask(srv, "livre.test.", dns.TypeA, "192.168.50.7"); r.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Errorf("liberado: %v", r.Answer)
	}
	// Domínio-sinal do Firefox continua NXDOMAIN.
	if r := ask(srv, "use-application-dns.net.", dns.TypeA, "192.168.50.7"); r.Rcode != dns.RcodeNameError {
		t.Errorf("domínio-sinal virou %v", r)
	}
	// Outros tipos (HTTPS/SVCB, TXT) seguem o modo de bloqueio.
	if r := ask(srv, "bloqueado.test.", dns.TypeHTTPS, "192.168.50.7"); len(r.Answer) != 0 {
		t.Errorf("HTTPS: %v", r.Answer)
	}
}

func TestPageAddrsPrefersLocalAddr(t *testing.T) {
	srv := redirectServer(t)
	v4, _ := srv.pageAddrs(origin{client: netip.MustParseAddr("192.168.50.7"), local: netip.MustParseAddr("192.168.60.1")})
	if v4.String() != "192.168.60.1" {
		t.Errorf("endereço da consulta deveria vencer: %v", v4)
	}
	v4, v6 := srv.pageAddrs(origin{client: netip.MustParseAddr("127.0.0.1")})
	if v4.String() != "127.0.0.1" || v6.String() != "::1" {
		t.Errorf("loopback: %v %v", v4, v6)
	}
	// Rede desconhecida: o primeiro IPv4 da máquina.
	if v4, _ := srv.pageAddrs(origin{client: netip.MustParseAddr("192.168.99.9")}); v4.String() != "10.8.0.1" {
		t.Errorf("rede desconhecida: %v", v4)
	}
}
