// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

// Package server atende as consultas DNS: controle de acesso, registros
// locais, filtro, cache e encaminhamento para os upstreams.
package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sync/singleflight"

	"github.com/ugoneiva/HeimdallDNS/internal/cache"
	"github.com/ugoneiva/HeimdallDNS/internal/clients"
	"github.com/ugoneiva/HeimdallDNS/internal/config"
	"github.com/ugoneiva/HeimdallDNS/internal/filter"
	"github.com/ugoneiva/HeimdallDNS/internal/forward"
	"github.com/ugoneiva/HeimdallDNS/internal/upstream"
)

// Status de uma consulta, para o log ao vivo e as estatísticas.
const (
	StatusForwarded = "forwarded" // respondida pelo upstream
	StatusCached    = "cached"
	StatusStale     = "stale" // do cache, vencida, renovando em segundo plano
	StatusBlocked   = "blocked"
	StatusIsolated  = "isolated"    // cliente isolado (kill switch)
	StatusLocal     = "local"       // registro local
	StatusRefused   = "refused"     // cliente fora das redes permitidas
	StatusError     = "error"       // upstream falhou (SERVFAIL)
	StatusInvalid   = "invalid"     // pergunta malformada
	StatusLimited   = "ratelimited" // cliente passou do limite de consultas por segundo
)

// ednsSize é o tamanho de UDP anunciado (recomendação do DNS Flag Day 2020).
const ednsSize = 1232

// Event descreve uma consulta atendida.
type Event struct {
	Time     time.Time     `json:"time"`
	Client   netip.Addr    `json:"client"`
	ClientID string        `json:"client_id,omitempty"`
	Display  string        `json:"client_name,omitempty"`
	Proto    string        `json:"proto"`
	Name     string        `json:"name"`
	Type     string        `json:"type"`
	Status   string        `json:"status"`
	Rcode    string        `json:"rcode"`
	Rule     string        `json:"rule,omitempty"`
	Category string        `json:"category,omitempty"` // "threat" (lista de ameaças) ou "nrd" (recém-registrado)
	Upstream string        `json:"upstream,omitempty"`
	Duration time.Duration `json:"duration_ns"`
}

// CategoryNRD marca bloqueios por domínio recém-registrado.
const CategoryNRD = "nrd"

// NRDBlocker diz se um domínio deve ser barrado por ter sido registrado há
// pouco (só quando o modo de bloqueio está ligado).
type NRDBlocker interface {
	Block(name string) (rule string, block bool)
}

// WebFilter é o filtro web por categorias e a busca segura.
type WebFilter interface {
	// Check aplica as categorias globais (global) e as do grupo (extra).
	Check(name string, global bool, extra []string) (rule, category string, blocked bool)
	// SafeSearch devolve o destino da busca segura ("" = não se aplica).
	SafeSearch(name string, global, group bool) string
}

// CategoryWebPrefix marca no evento um bloqueio do filtro web ("web:adulto").
const CategoryWebPrefix = "web:"

// Exchanger é o que o servidor precisa dos upstreams.
type Exchanger interface {
	Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error)
}

type Options struct {
	Listen       []string
	Allowed      []netip.Prefix
	BlockMode    string
	BlockTTL     uint32
	LocalRecords map[string][]netip.Addr // nome FQDN minúsculo → IPs
	Cache        *cache.Cache
	Filter       func() *filter.Matcher
	Upstream     Exchanger
	Clients      *clients.Registry // nil = sem radar
	NRD          NRDBlocker        // nil = sem bloqueio de recém-registrados
	WebFilter    WebFilter         // nil = sem filtro web
	// Encaminhamento condicional (domínios e redes internas para o DNS do AD
	// ou do roteador). nil = tudo vai para o Upstream.
	Forward *forward.Manager
	// PrivateUpstream diz se algum upstream é um IP privado; se nenhum for, a
	// consulta reversa de IP privado sem regra é respondida aqui (NXDOMAIN)
	// em vez de vazar para a internet.
	PrivateUpstream func() bool
	// Nomes dinâmicos (concessões DHCP): <nome>.<domínio> e o reverso.
	LocalLookup func(name string) []netip.Addr
	LocalPTR    func(ip netip.Addr) string
	// DNS criptografado (DoT/DoH). TLS precisa estar preenchido para usar
	// DoTListen ou DoHListen sem DoHPlain.
	TLS        *tls.Config
	PublicHost string   // ex.: dns.empresa.com.br (tokens de DoT por SNI)
	DoTListen  []string // ex.: [":853"]
	DoHListen  string   // ex.: ":443"
	DoHPlain   bool     // DoH em HTTP puro, atrás de um proxy reverso que termina o TLS
	Timeout    time.Duration
	Logger     *slog.Logger
	OnQuery    func(Event) // chamado para cada consulta; não deve bloquear
	RateLimit  RateLimit
	// OnRateLimit avisa (no máximo uma vez por minuto por IP) que um cliente
	// passou do limite; dropped é quantas consultas foram recusadas.
	OnRateLimit func(ip netip.Addr, clientID string, dropped uint64)
}

type Counters struct {
	Total     uint64 `json:"total"`
	Forwarded uint64 `json:"forwarded"`
	Cached    uint64 `json:"cached"`
	Blocked   uint64 `json:"blocked"`
	Isolated  uint64 `json:"isolated"`
	Local     uint64 `json:"local"`
	Refused   uint64 `json:"refused"`
	Errors    uint64 `json:"errors"`
}

type Server struct {
	opts     Options
	log      *slog.Logger
	sf       singleflight.Group
	servers  []*dns.Server
	addrs    []net.Addr
	dotAddrs []net.Addr
	doh      *http.Server
	dohAddr  net.Addr

	localTab atomic.Pointer[Local]
	protect  atomic.Pointer[Protection] // nil = proteções desligadas
	redirect atomic.Bool                // bloqueio aponta para a página do HeimdallDNS
	limiter  *rateLimiter

	total, forwarded, cached, blocked, isolated, local, refused, errs atomic.Uint64
}

// Local são as respostas da própria rede: endereços (A/AAAA) e apelidos
// (CNAME), com nomes FQDN minúsculos ("nas.casa.").
type Local struct {
	Hosts map[string][]netip.Addr
	CNAME map[string]string
}

// SetLocal troca os registros locais (painel, importação, réplica).
func (s *Server) SetLocal(l *Local) {
	if l == nil {
		l = &Local{}
	}
	s.localTab.Store(l)
}

func New(opts Options) *Server {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 5 * time.Second
	}
	if opts.Filter == nil {
		opts.Filter = func() *filter.Matcher { return nil }
	}
	s := &Server{opts: opts, log: opts.Logger, limiter: newRateLimiter(opts.RateLimit)}
	s.SetLocal(&Local{Hosts: opts.LocalRecords})
	return s
}

// Start abre UDP e TCP em cada endereço. Falha de bind volta como erro.
func (s *Server) Start() error {
	for _, addr := range s.opts.Listen {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			s.Shutdown(context.Background())
			return fmt.Errorf("udp %s: %w", addr, err)
		}
		// O TCP usa a mesma porta que o UDP recebeu (importa quando a porta é 0).
		tcpAddr := pc.LocalAddr().String()
		ln, err := net.Listen("tcp", tcpAddr)
		if err != nil {
			pc.Close()
			s.Shutdown(context.Background())
			return fmt.Errorf("tcp %s: %w", tcpAddr, err)
		}
		for _, srv := range []*dns.Server{
			{PacketConn: pc, Handler: s},
			{Listener: ln, Handler: s, ReadTimeout: 5 * time.Second, IdleTimeout: func() time.Duration { return 10 * time.Second }},
		} {
			s.servers = append(s.servers, srv)
			go func() {
				if err := srv.ActivateAndServe(); err != nil {
					s.log.Error("servidor DNS parou", "erro", err)
				}
			}()
		}
		s.addrs = append(s.addrs, pc.LocalAddr())
		s.log.Info("DNS ouvindo", "endereco", tcpAddr)
	}
	if err := s.startEncrypted(); err != nil {
		s.Shutdown(context.Background())
		return err
	}
	return nil
}

// Addrs devolve os endereços UDP efetivos (útil quando a porta é 0).
func (s *Server) Addrs() []net.Addr { return s.addrs }

// DoTAddrs e DoHAddr devolvem os endereços efetivos do DNS criptografado.
func (s *Server) DoTAddrs() []net.Addr { return s.dotAddrs }
func (s *Server) DoHAddr() net.Addr    { return s.dohAddr }

func (s *Server) Shutdown(ctx context.Context) {
	for _, srv := range s.servers {
		_ = srv.ShutdownContext(ctx)
	}
	if s.doh != nil {
		_ = s.doh.Shutdown(ctx)
	}
}

func (s *Server) Counters() Counters {
	return Counters{
		Total: s.total.Load(), Forwarded: s.forwarded.Load(), Cached: s.cached.Load(),
		Blocked: s.blocked.Load(), Isolated: s.isolated.Load(), Local: s.local.Load(), Refused: s.refused.Load(), Errors: s.errs.Load(),
	}
}

// origin diz quem pergunta e por qual transporte.
type origin struct {
	client netip.Addr
	proto  string     // udp, tcp, dot ou doh
	token  string     // token de acesso do aparelho (DoT por SNI, DoH pelo caminho)
	local  netip.Addr // endereço deste servidor em que a consulta chegou (se conhecido)
}

func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	o := origin{client: addrOf(w.RemoteAddr()), local: addrOf(w.LocalAddr()), proto: "udp"}
	if _, ok := w.RemoteAddr().(*net.TCPAddr); ok {
		o.proto = "tcp"
	}
	if cs, ok := w.(dns.ConnectionStater); ok {
		if st := cs.ConnectionState(); st != nil {
			o.proto, o.token = "dot", s.tokenFromSNI(st.ServerName)
		}
	}
	resp := s.answer(r, o)
	if resp == nil {
		if o.proto != "udp" {
			_ = w.Close()
		}
		return
	}
	if err := w.WriteMsg(resp); err != nil {
		s.log.Debug("falha ao responder", "erro", err)
	}
}

// tokenFromSNI extrai o token de "<token>.<host público>".
func (s *Server) tokenFromSNI(sni string) string {
	host := strings.ToLower(strings.TrimSuffix(s.opts.PublicHost, "."))
	if host == "" {
		return ""
	}
	label, ok := strings.CutSuffix(strings.ToLower(sni), "."+host)
	if !ok || label == "" || strings.Contains(label, ".") {
		return ""
	}
	return label
}

// answer resolve a pergunta para a origem e devolve a resposta pronta para
// enviar (nil = não responder). Vale para todos os transportes.
func (s *Server) answer(r *dns.Msg, o origin) *dns.Msg {
	ev := Event{Time: time.Now(), Proto: o.proto, Client: o.client}
	s.total.Add(1)

	// Quem pode perguntar: redes permitidas, ou um aparelho com token válido
	// (de qualquer lugar).
	trusted := s.allowed(o.client)
	var cl *clients.Client
	if s.opts.Clients != nil {
		if o.token != "" {
			if cl = s.opts.Clients.ObserveToken(o.token, ev.Time); cl != nil {
				trusted = true
			}
		}
		if cl == nil && trusted {
			cl = s.opts.Clients.Observe(o.client, ev.Time)
		}
	}
	limited := false
	if trusted && s.limiter != nil {
		ok, alert, dropped := s.limiter.allow(o.client.Unmap(), ev.Time)
		limited = !ok
		if alert && s.opts.OnRateLimit != nil {
			id := ""
			if cl != nil {
				id = cl.ID()
			}
			go s.opts.OnRateLimit(o.client.Unmap(), id, dropped)
		}
	}
	resp := s.handle(r, &ev, cl.Policy(), trusted, limited)
	if resp != nil && s.redirect.Load() && redirectable(&ev, r) {
		if m := s.redirectAnswer(r, o); m != nil {
			resp = m
		}
	}
	if resp != nil {
		s.finalize(r, resp, o.proto)
		ev.Rcode = dns.RcodeToString[resp.Rcode]
	} else {
		ev.Rcode = "DROP"
	}
	ev.Duration = time.Since(ev.Time)

	switch ev.Status {
	case StatusForwarded:
		s.forwarded.Add(1)
	case StatusCached, StatusStale:
		s.cached.Add(1)
	case StatusBlocked:
		s.blocked.Add(1)
		cl.CountBlocked()
	case StatusIsolated:
		s.isolated.Add(1)
		cl.CountBlocked()
	case StatusLocal:
		s.local.Add(1)
	case StatusRefused, StatusLimited:
		s.refused.Add(1)
	case StatusError:
		s.errs.Add(1)
	}
	if s.opts.OnQuery != nil {
		s.opts.OnQuery(ev)
	}
	return resp
}

// handle devolve a resposta (sem EDNS; write cuida disso) ou nil para não responder.
func (s *Server) handle(r *dns.Msg, ev *Event, pol *clients.Policy, trusted, limited bool) *dns.Msg {
	if !trusted {
		ev.Status = StatusRefused
		return reply(r, dns.RcodeRefused)
	}
	if r.Response || len(r.Question) != 1 {
		ev.Status = StatusInvalid
		return reply(r, dns.RcodeFormatError)
	}
	q := r.Question[0]
	ev.Name = strings.ToLower(q.Name)
	ev.Type = dns.TypeToString[q.Qtype]
	if ev.Type == "" {
		ev.Type = fmt.Sprintf("TYPE%d", q.Qtype)
	}
	if r.Opcode != dns.OpcodeQuery {
		ev.Status = StatusInvalid
		return reply(r, dns.RcodeNotImplemented)
	}

	if pol != nil {
		ev.ClientID, ev.Display = pol.ClientID, pol.Display
	}
	if limited {
		ev.Status, ev.Rule = StatusLimited, "limite de consultas por segundo"
		return reply(r, dns.RcodeRefused)
	}
	// Isolamento vem antes de tudo, inclusive dos registros locais.
	if pol.IsolatedFor(ev.Name) {
		ev.Status, ev.Rule = StatusIsolated, "cliente isolado"
		return s.blockedAnswer(r, pol.IsolateMode)
	}
	if m := s.signalAnswer(r, ev); m != nil {
		return m
	}

	if m := s.localAnswer(r, ev.Name); m != nil {
		ev.Status = StatusLocal
		return m
	}

	// Regras do cliente primeiro; depois as listas globais (se o cliente usa).
	global := true
	switch res := pol.Match(ev.Name); res.Verdict {
	case filter.Blocked:
		ev.Status, ev.Rule = StatusBlocked, "cliente: "+res.Rule
		return s.blockedAnswer(r, s.opts.BlockMode)
	case filter.Allowed:
		ev.Rule, global = "cliente: @@"+res.Rule, false
	}
	usesGlobal := pol == nil || !pol.SkipGlobal
	// Busca segura: troca o buscador pelo endereço "seguro" oficial (não é
	// bloqueio, então vale mesmo com exceção).
	if s.opts.WebFilter != nil {
		if target := s.opts.WebFilter.SafeSearch(ev.Name, usesGlobal, pol.SafeSearch()); target != "" {
			ev.Status, ev.Rule = StatusForwarded, "busca segura → "+strings.TrimSuffix(target, ".")
			return s.cnameAnswer(r, target)
		}
	}
	if global && usesGlobal {
		switch res := s.opts.Filter().Match(ev.Name); res.Verdict {
		case filter.Blocked:
			ev.Status, ev.Rule, ev.Category = StatusBlocked, res.Rule, res.Category
			return s.blockedAnswer(r, s.opts.BlockMode)
		case filter.Allowed:
			ev.Rule = "@@" + res.Rule // liberado por exceção; segue o fluxo normal
			global = false            // exceção também vale contra o bloqueio de recém-registrados
		}
	}
	if global && s.opts.WebFilter != nil {
		if rule, cat, block := s.opts.WebFilter.Check(ev.Name, usesGlobal, pol.WebCategories()); block {
			ev.Status, ev.Rule, ev.Category = StatusBlocked, "filtro web "+cat+": "+rule, CategoryWebPrefix+cat
			return s.blockedAnswer(r, s.opts.BlockMode)
		}
	}
	if global && s.opts.NRD != nil {
		if rule, block := s.opts.NRD.Block(ev.Name); block {
			ev.Status, ev.Rule, ev.Category = StatusBlocked, rule, CategoryNRD
			return s.blockedAnswer(r, s.opts.BlockMode)
		}
	}

	if q.Qtype == dns.TypePTR && forward.IsPrivateReverse(ev.Name) && (s.opts.PrivateUpstream == nil || !s.opts.PrivateUpstream()) {
		if _, _, ok := s.opts.Forward.Match(ev.Name); !ok {
			ev.Status, ev.Rule = StatusLocal, "reverso de IP privado"
			m := reply(r, dns.RcodeNameError)
			m.Authoritative = true
			return m
		}
	}

	do := false
	if opt := r.IsEdns0(); opt != nil {
		do = opt.Do()
	}
	key := cache.Key{Name: ev.Name, Qtype: q.Qtype, Qclass: q.Qclass, DO: do}
	if m, stale, ok := s.opts.Cache.Get(key); ok {
		ev.Status = StatusCached
		if stale {
			ev.Status = StatusStale
			go s.resolve(key, r.CheckingDisabled)
		}
		if b := s.inspect(r, m, ev, pol, global, usesGlobal); b != nil {
			return b
		}
		return m
	}

	m, ups, err := s.resolve(key, r.CheckingDisabled)
	ev.Upstream = ups
	if err != nil {
		ev.Status = StatusError
		s.log.Debug("upstream falhou", "nome", ev.Name, "erro", err)
		return reply(r, dns.RcodeServerFailure)
	}
	ev.Status = StatusForwarded
	if b := s.inspect(r, m, ev, pol, global, usesGlobal); b != nil {
		return b
	}
	return m.Copy()
}

// forwarded marca o upstream de uma regra de encaminhamento no histórico.
type forwarded struct {
	g     *upstream.Group
	label string
}

func (f forwarded) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	m, addr, err := f.g.Exchange(ctx, req)
	return m, addr + " (" + f.label + ")", err
}

type resolved struct {
	msg  *dns.Msg
	addr string
}

// resolve consulta o upstream e guarda no cache. Consultas iguais que chegam
// ao mesmo tempo esperam a mesma resposta (uma ida só ao upstream).
func (s *Server) resolve(key cache.Key, cd bool) (*dns.Msg, string, error) {
	sfKey := fmt.Sprintf("%s|%d|%d|%t|%t", key.Name, key.Qtype, key.Qclass, key.DO, cd)
	v, err, _ := s.sf.Do(sfKey, func() (any, error) {
		req := new(dns.Msg)
		req.SetQuestion(key.Name, key.Qtype)
		req.Question[0].Qclass = key.Qclass
		req.RecursionDesired = true
		req.CheckingDisabled = cd
		req.AuthenticatedData = true
		req.SetEdns0(ednsSize, key.DO)
		ctx, cancel := context.WithTimeout(context.Background(), s.opts.Timeout)
		defer cancel()
		var ex Exchanger = s.opts.Upstream
		if g, label, ok := s.opts.Forward.Match(key.Name); ok {
			// Nome interno: só os servidores da regra, sem cair para a internet.
			ex = forwarded{g, label}
		}
		resp, addr, err := ex.Exchange(ctx, req)
		if err != nil {
			return nil, err
		}
		if !cd {
			s.opts.Cache.Set(key, resp)
		}
		return resolved{resp, addr}, nil
	})
	if err != nil {
		return nil, "", err
	}
	res := v.(resolved)
	return res.msg, res.addr, nil
}

func (s *Server) localAnswer(r *dns.Msg, name string) *dns.Msg {
	q := r.Question[0]
	if q.Qtype == dns.TypePTR && s.opts.LocalPTR != nil {
		if ip, ok := reverseIP(name); ok {
			if host := s.opts.LocalPTR(ip); host != "" {
				m := reply(r, dns.RcodeSuccess)
				m.Authoritative = true
				m.Answer = []dns.RR{&dns.PTR{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: host}}
				return m
			}
		}
	}
	tab := s.localTab.Load()
	m := reply(r, dns.RcodeSuccess)
	m.Authoritative = true
	// Apelidos: segue a cadeia (até 8 passos) e responde o destino, local ou
	// pelo upstream.
	owner := q.Name
	for range 8 {
		target, ok := tab.CNAME[name]
		if !ok {
			break
		}
		m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target})
		if q.Qtype == dns.TypeCNAME {
			return m
		}
		name, owner = target, target
	}
	ips, ok := tab.Hosts[name]
	if !ok && s.opts.LocalLookup != nil {
		ips = s.opts.LocalLookup(name)
		ok = len(ips) > 0
	}
	if !ok {
		if len(m.Answer) == 0 {
			return nil
		}
		// Destino fora da rede: pergunta ao upstream (com cache).
		key := cache.Key{Name: name, Qtype: q.Qtype, Qclass: q.Qclass}
		up, _, hit := s.opts.Cache.Get(key)
		if !hit {
			var err error
			if up, _, err = s.resolve(key, false); err != nil {
				return m // só o CNAME: o resolvedor do aparelho completa
			}
		}
		m.Answer = append(m.Answer, up.Copy().Answer...)
		return m
	}
	for _, ip := range ips {
		hdr := dns.RR_Header{Name: owner, Class: dns.ClassINET, Ttl: 300}
		switch {
		case q.Qtype == dns.TypeA && ip.Is4():
			hdr.Rrtype = dns.TypeA
			m.Answer = append(m.Answer, &dns.A{Hdr: hdr, A: ip.AsSlice()})
		case q.Qtype == dns.TypeAAAA && ip.Is6():
			hdr.Rrtype = dns.TypeAAAA
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: hdr, AAAA: ip.AsSlice()})
		}
	}
	return m
}

// cnameAnswer responde com um apelido para target e, junto, a resposta do
// destino (do cache ou do upstream). Se o upstream falhar, vai só o CNAME e o
// resolvedor do aparelho completa.
func (s *Server) cnameAnswer(r *dns.Msg, target string) *dns.Msg {
	q := r.Question[0]
	m := reply(r, dns.RcodeSuccess)
	m.Answer = []dns.RR{&dns.CNAME{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target}}
	if q.Qtype == dns.TypeCNAME {
		return m
	}
	key := cache.Key{Name: target, Qtype: q.Qtype, Qclass: q.Qclass}
	up, _, hit := s.opts.Cache.Get(key)
	if !hit {
		var err error
		if up, _, err = s.resolve(key, false); err != nil {
			return m
		}
	}
	m.Answer = append(m.Answer, up.Copy().Answer...)
	return m
}

func (s *Server) blockedAnswer(r *dns.Msg, mode string) *dns.Msg {
	q := r.Question[0]
	var m *dns.Msg
	switch mode {
	case config.BlockDrop:
		return nil
	case config.BlockRefused:
		m = reply(r, dns.RcodeRefused)
	case config.BlockNXDomain:
		m = reply(r, dns.RcodeNameError)
		m.Ns = []dns.RR{s.soa(q.Name)}
	default: // null
		m = reply(r, dns.RcodeSuccess)
		hdr := dns.RR_Header{Name: q.Name, Class: dns.ClassINET, Ttl: s.opts.BlockTTL}
		switch q.Qtype {
		case dns.TypeA:
			hdr.Rrtype = dns.TypeA
			m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero.To4()}}
		case dns.TypeAAAA:
			hdr.Rrtype = dns.TypeAAAA
			m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
		default:
			m.Ns = []dns.RR{s.soa(q.Name)}
		}
	}
	m.Extra = append(m.Extra, blockedEDE())
	return m
}

// soa sintética, para o cliente guardar a resposta negativa por BlockTTL.
func (s *Server) soa(name string) dns.RR {
	return &dns.SOA{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: s.opts.BlockTTL},
		Ns:  "heimdall.", Mbox: "hostmaster.heimdall.",
		Serial: 1, Refresh: 1800, Retry: 900, Expire: 604800, Minttl: s.opts.BlockTTL,
	}
}

// blockedEDE marca a resposta com o Extended DNS Error 15 (Blocked, RFC 8914).
// Vai num OPT provisório que write funde no OPT final (ou descarta sem EDNS).
func blockedEDE() dns.RR {
	o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	o.Option = append(o.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeBlocked, ExtraText: "HeimdallDNS"})
	return o
}

// finalize ajusta a resposta ao pedido do cliente (ID, caixa da pergunta,
// EDNS e truncamento, que só vale no UDP).
func (s *Server) finalize(r, m *dns.Msg, proto string) {
	m.Id = r.Id
	m.Response = true
	m.Opcode = r.Opcode
	m.RecursionDesired = r.RecursionDesired
	m.RecursionAvailable = true
	m.Question = r.Question

	var opts []dns.EDNS0
	extra := m.Extra[:0]
	for _, rr := range m.Extra {
		if o, ok := rr.(*dns.OPT); ok {
			opts = append(opts, o.Option...)
			continue
		}
		extra = append(extra, rr)
	}
	m.Extra = extra

	size := dns.MinMsgSize
	if ro := r.IsEdns0(); ro != nil {
		o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
		o.SetUDPSize(ednsSize)
		o.SetDo(ro.Do())
		for _, e := range opts {
			if _, ok := e.(*dns.EDNS0_EDE); ok {
				o.Option = append(o.Option, e)
			}
		}
		m.Extra = append(m.Extra, o)
		size = max(dns.MinMsgSize, min(int(ro.UDPSize()), ednsSize))
	}
	if proto != "udp" {
		size = dns.MaxMsgSize
	}
	m.Compress = true
	m.Truncate(size)
}

// Allowed diz se o endereço está nas redes que podem usar o DNS (a página de
// bloqueio segue a mesma regra).
func (s *Server) Allowed(a netip.Addr) bool { return s.allowed(a.Unmap()) || s.allowed(a) }

func (s *Server) allowed(a netip.Addr) bool {
	if !a.IsValid() {
		return false
	}
	for _, p := range s.opts.Allowed {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func reply(r *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	return m
}

func addrOf(a net.Addr) netip.Addr {
	var ip net.IP
	switch v := a.(type) {
	case *net.UDPAddr:
		ip = v.IP
	case *net.TCPAddr:
		ip = v.IP
	default:
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			return ap.Addr().Unmap()
		}
		return netip.Addr{}
	}
	addr, _ := netip.AddrFromSlice(ip)
	return addr.Unmap()
}

// reverseIP lê "4.3.2.1.in-addr.arpa." como 1.2.3.4 (só IPv4).
func reverseIP(name string) (netip.Addr, bool) {
	rest, ok := strings.CutSuffix(strings.ToLower(name), ".in-addr.arpa.")
	if !ok {
		return netip.Addr{}, false
	}
	p := strings.Split(rest, ".")
	if len(p) != 4 {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(p[3] + "." + p[2] + "." + p[1] + "." + p[0])
	return a, err == nil
}
