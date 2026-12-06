// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package server

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Página de bloqueio: com o redirecionamento ligado, um nome bloqueado
// responde com o IP deste servidor em vez de 0.0.0.0. Um site HTTP abre então
// a página do HeimdallDNS explicando o bloqueio; um site HTTPS continua
// falhando (o navegador não aceita o certificado de outro nome), como antes.

// SetBlockRedirect liga ou desliga o redirecionamento.
func (s *Server) SetBlockRedirect(on bool) { s.redirect.Store(on) }

// BlockRedirect diz se o redirecionamento está ligado.
func (s *Server) BlockRedirect() bool { return s.redirect.Load() }

// redirectable diz se este bloqueio pode virar a página: só os de filtro
// (listas, regras, filtro web, recém-registrados, CNAME). Isolamento tem modo
// próprio; o domínio-sinal precisa do NXDOMAIN; rebinding é ataque.
func redirectable(ev *Event, r *dns.Msg) bool {
	if ev.Status != StatusBlocked || ev.Category == CategorySignal || ev.Category == CategoryRebind || len(r.Question) != 1 {
		return false
	}
	q := r.Question[0]
	return q.Qtype == dns.TypeA || q.Qtype == dns.TypeAAAA
}

// redirectAnswer responde com o endereço do servidor que o aparelho alcança.
// Sem um endereço da família pedida, devolve nil (fica a resposta comum).
func (s *Server) redirectAnswer(r *dns.Msg, o origin) *dns.Msg {
	q := r.Question[0]
	v4, v6 := s.pageAddrs(o)
	hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: s.opts.BlockTTL}
	m := reply(r, dns.RcodeSuccess)
	switch {
	case q.Qtype == dns.TypeA && v4.IsValid():
		hdr.Rrtype = dns.TypeA
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: v4.AsSlice()}}
	case q.Qtype == dns.TypeAAAA && v6.IsValid():
		hdr.Rrtype = dns.TypeAAAA
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: v6.AsSlice()}}
	default:
		return nil
	}
	m.Extra = append(m.Extra, blockedEDE())
	return m
}

// pageAddrs escolhe os endereços deste servidor para o aparelho: o endereço
// em que a consulta chegou, se for específico; senão o da interface que está
// na mesma rede do aparelho; senão o primeiro endereço privado.
func (s *Server) pageAddrs(o origin) (v4, v6 netip.Addr) {
	if l := o.local.Unmap(); l.IsValid() && !l.IsUnspecified() && !l.IsLoopback() {
		if l.Is4() {
			v4 = l
		} else {
			v6 = l
		}
	}
	c := o.client.Unmap()
	if c.IsLoopback() {
		if !v4.IsValid() {
			v4 = netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		if !v6.IsValid() {
			v6 = netip.IPv6Loopback()
		}
		return v4, v6
	}
	var first4, first6 netip.Addr
	for _, p := range localPrefixes() {
		a := p.Addr()
		if a.Is4() {
			if !v4.IsValid() && c.Is4() && p.Contains(c) {
				v4 = a
			}
			if !first4.IsValid() {
				first4 = a
			}
			continue
		}
		if a.IsLinkLocalUnicast() {
			continue
		}
		if !v6.IsValid() && c.Is6() && p.Contains(c) {
			v6 = a
		}
		if !first6.IsValid() && a.IsPrivate() {
			first6 = a
		}
	}
	if !v4.IsValid() {
		v4 = first4
	}
	if !v6.IsValid() && c.Is6() {
		v6 = first6
	}
	return v4, v6
}

// Endereços das interfaces, relidos a cada minuto (o Wi-Fi e o DHCP mudam).
var (
	ifMu      sync.Mutex
	ifCache   []netip.Prefix
	ifCacheAt time.Time
	// interfaceAddrs é trocado nos testes.
	interfaceAddrs = net.InterfaceAddrs
)

func localPrefixes() []netip.Prefix {
	ifMu.Lock()
	defer ifMu.Unlock()
	if ifCache != nil && time.Since(ifCacheAt) < time.Minute {
		return ifCache
	}
	addrs, err := interfaceAddrs()
	if err != nil {
		return ifCache
	}
	out := []netip.Prefix{}
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(n.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		bits, _ := n.Mask.Size()
		out = append(out, netip.PrefixFrom(ip, bits))
	}
	ifCache, ifCacheAt = out, time.Now()
	return out
}

func resetInterfaceCache() {
	ifMu.Lock()
	ifCache = nil
	ifMu.Unlock()
}
