// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package server

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/miekg/dns"

	"github.com/ugoneiva/HeimdallDNS/internal/clients"
	"github.com/ugoneiva/HeimdallDNS/internal/config"
	"github.com/ugoneiva/HeimdallDNS/internal/filter"
)

// Categorias de bloqueio das proteções (campo Category do evento).
const (
	CategoryRebind = "rebind" // resposta pública apontando para IP interno
	CategorySignal = "signal" // domínio-sinal (Firefox DoH, iCloud Private Relay)
)

// Protection são as defesas que olham a resposta (ou nomes especiais), e não
// só o nome perguntado. Editáveis no painel e sincronizadas nas réplicas.
type Protection struct {
	CNAMECheck       bool     `json:"cname_check"`
	Rebind           bool     `json:"rebind"`
	RebindAllow      []string `json:"rebind_allow"`
	FirefoxCanary    bool     `json:"firefox_canary"`
	BlockICloudRelay bool     `json:"block_icloud_relay"`
}

// ProtectionFromConfig converte a seção dns.protection do YAML.
func ProtectionFromConfig(c config.Protection) Protection {
	return Protection{
		CNAMECheck: c.CNAMECheck, Rebind: c.Rebind, RebindAllow: c.RebindAllow,
		FirefoxCanary: c.FirefoxCanary, BlockICloudRelay: c.BlockICloudRelay,
	}
}

// Normalize limpa a lista de exceções (minúsculas, sem ponto final, sem
// repetidos) e devolve o resultado.
func (p Protection) Normalize() Protection {
	out := make([]string, 0, len(p.RebindAllow))
	for _, d := range p.RebindAllow {
		d = strings.Trim(strings.ToLower(strings.TrimSpace(d)), ".")
		d = strings.TrimPrefix(d, "*.")
		if d != "" && !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	p.RebindAllow = out
	return p
}

// SetProtection troca as proteções em uso (painel, réplica).
func (s *Server) SetProtection(p Protection) {
	p = p.Normalize()
	s.protect.Store(&p)
}

// Protection devolve as proteções em uso.
func (s *Server) Protection() Protection {
	if p := s.protect.Load(); p != nil {
		return *p
	}
	return Protection{}
}

// RebindActive diz se a proteção contra rebinding está valendo: com um
// upstream na rede interna (o DNS do AD ou do roteador como upstream geral)
// as respostas internas são legítimas e ela fica suspensa.
func (s *Server) RebindActive() bool {
	p := s.protect.Load()
	return p != nil && p.Rebind && (s.opts.PrivateUpstream == nil || !s.opts.PrivateUpstream())
}

// Domínios-sinal: a resposta NXDOMAIN avisa o aparelho que a rede filtra.
const (
	firefoxCanary = "use-application-dns.net."
)

var icloudRelay = []string{"mask.icloud.com.", "mask-h2.icloud.com."}

// signalAnswer responde os domínios-sinal ligados (nil = não é um deles).
func (s *Server) signalAnswer(r *dns.Msg, ev *Event) *dns.Msg {
	p := s.protect.Load()
	if p == nil {
		return nil
	}
	var rule string
	switch {
	case p.FirefoxCanary && ev.Name == firefoxCanary:
		rule = "sinal: Firefox sem DNS criptografado próprio"
	case p.BlockICloudRelay && slices.Contains(icloudRelay, ev.Name):
		rule = "sinal: Retransmissão Privada do iCloud bloqueada"
	default:
		return nil
	}
	ev.Status, ev.Rule, ev.Category = StatusBlocked, rule, CategorySignal
	m := reply(r, dns.RcodeNameError)
	m.Ns = []dns.RR{s.soa(r.Question[0].Name)}
	return m
}

// inspect confere a resposta do upstream (ou do cache) para este cliente:
// destinos da cadeia de CNAME contra as listas e regras, e IP interno numa
// resposta pública. Devolve a resposta de bloqueio ou nil se a resposta passa.
func (s *Server) inspect(r, m *dns.Msg, ev *Event, pol *clients.Policy, global, usesGlobal bool) *dns.Msg {
	p := s.protect.Load()
	if p == nil || m == nil || m.Rcode != dns.RcodeSuccess {
		return nil
	}
	if p.CNAMECheck {
		if blocked := s.checkCNAME(m, ev, pol, global, usesGlobal); blocked {
			return s.blockedAnswer(r, s.opts.BlockMode)
		}
	}
	if p.Rebind && s.RebindActive() && !s.rebindExempt(ev.Name, p) {
		for _, rr := range m.Answer {
			var ip netip.Addr
			switch v := rr.(type) {
			case *dns.A:
				ip, _ = netip.AddrFromSlice(v.A)
			case *dns.AAAA:
				ip, _ = netip.AddrFromSlice(v.AAAA)
			default:
				continue
			}
			if internalIP(ip) {
				// O CNAME pode ter levado a um nome liberado (ex.: plex.direct).
				if s.rebindExempt(strings.ToLower(rr.Header().Name), p) {
					continue
				}
				ev.Status, ev.Category = StatusBlocked, CategoryRebind
				ev.Rule = "proteção contra DNS rebinding: resposta pública com IP interno " + ip.Unmap().String()
				return s.blockedAnswer(r, s.opts.BlockMode)
			}
		}
	}
	return nil
}

// checkCNAME devolve true (e preenche o evento) se algum destino da cadeia de
// CNAME está bloqueado para este cliente.
func (s *Server) checkCNAME(m *dns.Msg, ev *Event, pol *clients.Policy, global, usesGlobal bool) bool {
	for _, rr := range m.Answer {
		c, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		target := strings.ToLower(c.Target)
		if target == ev.Name {
			continue
		}
		short := strings.TrimSuffix(target, ".")
		switch res := pol.Match(target); res.Verdict {
		case filter.Blocked:
			ev.Status, ev.Rule = StatusBlocked, "cliente: "+res.Rule+" (CNAME "+short+")"
			return true
		case filter.Allowed:
			return false // exceção do cliente vale para o resto da cadeia
		}
		if !global || !usesGlobal {
			continue
		}
		switch res := s.opts.Filter().Match(target); res.Verdict {
		case filter.Blocked:
			ev.Status, ev.Rule, ev.Category = StatusBlocked, res.Rule+" (CNAME "+short+")", res.Category
			return true
		case filter.Allowed:
			return false
		}
		if s.opts.WebFilter != nil {
			if rule, cat, block := s.opts.WebFilter.Check(target, usesGlobal, pol.WebCategories()); block {
				ev.Status, ev.Category = StatusBlocked, CategoryWebPrefix+cat
				ev.Rule = "filtro web " + cat + ": " + rule + " (CNAME " + short + ")"
				return true
			}
		}
	}
	return false
}

// rebindExempt: nomes que podem responder IP interno (localhost, zonas do
// encaminhamento condicional e as exceções configuradas).
func (s *Server) rebindExempt(name string, p *Protection) bool {
	n := strings.TrimSuffix(name, ".")
	if n == "localhost" || strings.HasSuffix(n, ".localhost") {
		return true
	}
	if _, _, ok := s.opts.Forward.Match(name); ok {
		return true
	}
	for _, d := range p.RebindAllow {
		if n == d || strings.HasSuffix(n, "."+d) {
			return true
		}
	}
	return false
}

// rebindNets são as redes que uma resposta da internet não deveria trazer.
// 0.0.0.0 e :: ficam de fora: são a resposta de bloqueio de upstreams que
// filtram (AdGuard DNS, por exemplo).
var rebindNets = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

func internalIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, p := range rebindNets {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
