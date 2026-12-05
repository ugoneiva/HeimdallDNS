// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package server

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/ugoneiva/HeimdallDNS/internal/cache"
	"github.com/ugoneiva/HeimdallDNS/internal/config"
	"github.com/ugoneiva/HeimdallDNS/internal/filter"
	"github.com/ugoneiva/HeimdallDNS/internal/upstream"
)

// scriptedUpstream responde de acordo com o nome perguntado.
func scriptedUpstream(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := func(name, ip string) dns.RR {
		return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(ip)}
	}
	cname := func(name, target string) dns.RR {
		return &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target}
	}
	answers := map[string][]dns.RR{
		"metrics.loja.com.":        {cname("metrics.loja.com.", "loja.rastreador.test."), a("loja.rastreador.test.", "1.2.3.4")},
		"cdn.loja.com.":            {cname("cdn.loja.com.", "loja.cdn.test."), a("loja.cdn.test.", "1.2.3.5")},
		"rebind.ruim.com.":         {a("rebind.ruim.com.", "192.168.1.1")},
		"cgnat.ruim.com.":          {a("cgnat.ruim.com.", "100.64.1.1")},
		"x.plex.direct.":           {a("x.plex.direct.", "192.168.1.5")},
		"apelido.ruim.com.":        {cname("apelido.ruim.com.", "y.plex.direct."), a("y.plex.direct.", "192.168.1.6")},
		"localhost.":               {a("localhost.", "127.0.0.1")},
		"zero.com.":                {a("zero.com.", "0.0.0.0")},
		"mask.icloud.com.":         {a("mask.icloud.com.", "17.1.1.1")},
		"use-application-dns.net.": {a("use-application-dns.net.", "5.5.5.5")},
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		q := r.Question[0]
		if q.Qtype == dns.TypeA {
			if rrs, ok := answers[q.Name]; ok {
				m.Answer = rrs
			} else {
				m.Answer = []dns.RR{a(q.Name, "1.2.3.4")}
			}
		}
		if q.Qtype == dns.TypeAAAA && q.Name == "v6.ruim.com." {
			m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300}, AAAA: net.ParseIP("fd00::1")}}
		}
		w.WriteMsg(m)
	})}
	go srv.ActivateAndServe()
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

// privUpstream simula um upstream na rede interna (DNS do AD ou do roteador).
var privUpstream atomic.Bool

func startProtected(t *testing.T, p Protection) (*Server, string, chan Event) {
	t.Helper()
	ups, err := upstream.New(upstream.Options{Servers: []string{scriptedUpstream(t)}, Timeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ups.Close() })
	b := filter.NewBuilder()
	b.AddLine("||rastreador.test^", false)
	mt := b.Build()
	evc := make(chan Event, 50)
	srv := New(Options{
		Listen: []string{"127.0.0.1:0"}, Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")},
		BlockMode: config.BlockNull, BlockTTL: 10, Cache: cache.New(cache.Options{Size: 100}),
		Filter: func() *filter.Matcher { return mt }, Upstream: ups,
		OnQuery:         func(e Event) { evc <- e },
		PrivateUpstream: privUpstream.Load,
	})
	srv.SetProtection(p)
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Shutdown(t.Context()) })
	return srv, srv.Addrs()[0].String(), evc
}

func nextEvent(t *testing.T, evc chan Event) Event {
	t.Helper()
	select {
	case e := <-evc:
		return e
	case <-time.After(2 * time.Second):
		t.Fatal("evento não chegou")
	}
	return Event{}
}

func lastA(t *testing.T, r *dns.Msg) string {
	t.Helper()
	for i := len(r.Answer) - 1; i >= 0; i-- {
		if a, ok := r.Answer[i].(*dns.A); ok {
			return a.A.String()
		}
	}
	t.Fatalf("sem A: %v", r)
	return ""
}

func TestCNAMEUncloaking(t *testing.T) {
	_, a, evc := startProtected(t, Protection{CNAMECheck: true})
	// Duas vezes: a segunda vem do cache e também tem que ser barrada.
	for _, want := range []string{StatusBlocked, StatusBlocked} {
		if ip := firstA(t, query(t, a, "metrics.loja.com", dns.TypeA, "udp")); ip != "0.0.0.0" {
			t.Fatalf("CNAME para rastreador passou: %s", ip)
		}
		if e := nextEvent(t, evc); e.Status != want || e.Rule == "" {
			t.Errorf("evento = %+v", e)
		}
	}
	if ip := lastA(t, query(t, a, "cdn.loja.com", dns.TypeA, "udp")); ip != "1.2.3.5" {
		t.Errorf("CNAME limpo foi barrado: %s", ip)
	}

	_, a2, _ := startProtected(t, Protection{})
	if ip := lastA(t, query(t, a2, "metrics.loja.com", dns.TypeA, "udp")); ip != "1.2.3.4" {
		t.Errorf("sem a conferência, o CNAME passa: %s", ip)
	}
}

func TestRebindProtection(t *testing.T) {
	srv, a, evc := startProtected(t, Protection{Rebind: true, RebindAllow: []string{"Plex.Direct."}})
	for _, n := range []string{"rebind.ruim.com", "cgnat.ruim.com"} {
		if ip := firstA(t, query(t, a, n, dns.TypeA, "udp")); ip != "0.0.0.0" {
			t.Errorf("%s: IP interno passou: %s", n, ip)
		}
		if e := nextEvent(t, evc); e.Category != CategoryRebind || e.Status != StatusBlocked {
			t.Errorf("%s: evento = %+v", n, e)
		}
	}
	r := query(t, a, "v6.ruim.com", dns.TypeAAAA, "udp")
	if aaaa, ok := r.Answer[0].(*dns.AAAA); !ok || !aaaa.AAAA.IsUnspecified() {
		t.Errorf("AAAA interno passou: %v", r.Answer)
	}
	nextEvent(t, evc)
	for n, want := range map[string]string{
		"x.plex.direct": "192.168.1.5", "apelido.ruim.com": "192.168.1.6",
		"localhost": "127.0.0.1", "zero.com": "0.0.0.0", "publico.com": "1.2.3.4",
	} {
		if ip := lastA(t, query(t, a, n, dns.TypeA, "udp")); ip != want {
			t.Errorf("%s = %s, esperado %s", n, ip, want)
		}
		if e := nextEvent(t, evc); e.Status == StatusBlocked {
			t.Errorf("%s bloqueado: %+v", n, e)
		}
	}

	// Upstream na rede interna (DNS do AD/roteador): proteção suspensa.
	privUpstream.Store(true)
	t.Cleanup(func() { privUpstream.Store(false) })
	if srv.RebindActive() {
		t.Error("RebindActive com upstream interno")
	}
	if ip := firstA(t, query(t, a, "rebind.ruim.com", dns.TypeA, "udp")); ip != "192.168.1.1" {
		t.Errorf("com upstream interno a resposta interna é legítima: %s", ip)
	}
}

func TestSignalDomains(t *testing.T) {
	srv, a, evc := startProtected(t, Protection{FirefoxCanary: true})
	if r := query(t, a, "use-application-dns.net", dns.TypeA, "udp"); r.Rcode != dns.RcodeNameError {
		t.Errorf("canário do Firefox = %s", dns.RcodeToString[r.Rcode])
	}
	if e := nextEvent(t, evc); e.Category != CategorySignal {
		t.Errorf("evento = %+v", e)
	}
	if r := query(t, a, "mask.icloud.com", dns.TypeA, "udp"); r.Rcode != dns.RcodeSuccess {
		t.Errorf("iCloud Private Relay desligado deveria passar: %s", dns.RcodeToString[r.Rcode])
	}
	nextEvent(t, evc)
	srv.SetProtection(Protection{BlockICloudRelay: true})
	for _, n := range []string{"mask.icloud.com", "MASK-H2.icloud.com"} {
		if r := query(t, a, n, dns.TypeAAAA, "tcp"); r.Rcode != dns.RcodeNameError {
			t.Errorf("%s = %s", n, dns.RcodeToString[r.Rcode])
		}
		nextEvent(t, evc)
	}
	if r := query(t, a, "use-application-dns.net", dns.TypeA, "udp"); r.Rcode != dns.RcodeSuccess {
		t.Errorf("canário desligado deveria passar")
	}
}

func TestProtectionNormalize(t *testing.T) {
	p := Protection{RebindAllow: []string{" *.Plex.Direct. ", "plex.direct", "", "Exemplo.com"}}.Normalize()
	if len(p.RebindAllow) != 2 || p.RebindAllow[0] != "plex.direct" || p.RebindAllow[1] != "exemplo.com" {
		t.Errorf("Normalize = %q", p.RebindAllow)
	}
}
