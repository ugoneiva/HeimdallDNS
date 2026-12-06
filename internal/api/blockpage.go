// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package api

import (
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ugoneiva/HeimdallDNS/internal/clients"
	"github.com/ugoneiva/HeimdallDNS/internal/filter"
	"github.com/ugoneiva/HeimdallDNS/internal/notify"
	"github.com/ugoneiva/HeimdallDNS/internal/querylog"
	"github.com/ugoneiva/HeimdallDNS/internal/server"
	"github.com/ugoneiva/HeimdallDNS/internal/store"
	"github.com/ugoneiva/HeimdallDNS/internal/webfilter"
)

// BlockPageKey guarda as opções da página editadas no painel.
const BlockPageKey = "blockpage"

// Limites da página (sem login, então tudo com teto).
const (
	blockPageRequestsPerHour = 5   // pedidos de liberação por aparelho
	blockPageHitsPerMinute   = 120 // acessos por IP
	blockPageNoteMax         = 300
	blockPageRecent          = 40 // domínios distintos na lista de bloqueios recentes
)

// BlockPageSettings são as opções da página "Por que fui bloqueado?".
type BlockPageSettings struct {
	Enabled      bool   `json:"enabled"`       // página e pedidos de liberação
	RedirectHTTP bool   `json:"redirect_http"` // bloqueio aponta para este servidor (sites http mostram a página)
	Message      string `json:"message"`       // recado do administrador mostrado na página
}

// BlockPage é a página servida em HTTP puro (porta 80) para os aparelhos da
// rede: explica os bloqueios do próprio aparelho e recebe pedidos de
// liberação. A mesma porta responde aos desafios HTTP-01 do Let's Encrypt.
type BlockPage struct {
	srv      *server.Server
	settings atomic.Pointer[BlockPageSettings]
	api      atomic.Pointer[api]

	addr      atomic.Pointer[string] // endereço em que está ouvindo ("" = não está)
	listenErr atomic.Pointer[string]

	acmeMu sync.Mutex
	acme   map[string]string

	hitsMu sync.Mutex
	hits   map[netip.Addr]*hitWindow
}

type hitWindow struct {
	start time.Time
	n     int
}

// NewBlockPage cria a página com as opções iniciais (as do arquivo).
func NewBlockPage(srv *server.Server, s BlockPageSettings) *BlockPage {
	b := &BlockPage{srv: srv, acme: map[string]string{}, hits: map[netip.Addr]*hitWindow{}}
	b.apply(s)
	return b
}

// LoadBlockPage aplica as opções salvas no painel, se houver.
func LoadBlockPage(st *store.Store, b *BlockPage) error {
	var s BlockPageSettings
	ok, err := st.GetJSON(BlockPageKey, &s)
	if err != nil || !ok {
		return err
	}
	b.apply(s)
	return nil
}

func (b *BlockPage) apply(s BlockPageSettings) {
	s.Message = strings.TrimSpace(s.Message)
	b.settings.Store(&s)
	// O redirecionamento só faz sentido com a página no ar.
	b.srv.SetBlockRedirect(s.Enabled && s.RedirectHTTP && b.Listening())
}

// Settings devolve as opções em uso.
func (b *BlockPage) Settings() BlockPageSettings { return *b.settings.Load() }

// Serve atende na escuta já aberta (bloqueia até o servidor fechar).
func (b *BlockPage) Serve(hs *http.Server, ln net.Listener) error {
	a := ln.Addr().String()
	b.addr.Store(&a)
	b.apply(b.Settings())
	defer func() {
		empty := ""
		b.addr.Store(&empty)
		b.srv.SetBlockRedirect(false)
	}()
	hs.Handler = b
	return hs.Serve(ln)
}

// SetListenError registra por que a porta não abriu (aparece no painel).
func (b *BlockPage) SetListenError(err error) {
	msg := err.Error()
	b.listenErr.Store(&msg)
}

// Listening diz se a página está no ar.
func (b *BlockPage) Listening() bool { p := b.addr.Load(); return p != nil && *p != "" }

func (b *BlockPage) status() map[string]any {
	out := map[string]any{"listening": b.Listening(), "address": "", "error": ""}
	if p := b.addr.Load(); p != nil {
		out["address"] = *p
	}
	if p := b.listenErr.Load(); p != nil {
		out["error"] = *p
	}
	return out
}

// SetHTTP01 e DeleteHTTP01 publicam a resposta do desafio HTTP-01 do Let's
// Encrypt nesta mesma porta (o certificado não precisa abrir a 80 à parte).
func (b *BlockPage) SetHTTP01(path, value string) {
	b.acmeMu.Lock()
	b.acme[path] = value
	b.acmeMu.Unlock()
}

func (b *BlockPage) DeleteHTTP01(path string) {
	b.acmeMu.Lock()
	delete(b.acme, path)
	b.acmeMu.Unlock()
}

func (b *BlockPage) allowHit(ip netip.Addr, now time.Time) bool {
	b.hitsMu.Lock()
	defer b.hitsMu.Unlock()
	if len(b.hits) > 4096 { // não cresce sem limite
		for k, v := range b.hits {
			if now.Sub(v.start) > time.Minute {
				delete(b.hits, k)
			}
		}
	}
	h := b.hits[ip]
	if h == nil || now.Sub(h.start) > time.Minute {
		h = &hitWindow{start: now}
		b.hits[ip] = h
	}
	h.n++
	return h.n <= blockPageHitsPerMinute
}

func (b *BlockPage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/.well-known/acme-challenge/") {
		b.acmeMu.Lock()
		v, ok := b.acme[r.URL.Path]
		b.acmeMu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(v))
		return
	}
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Cache-Control", "no-store")

	ip := addrFromRemote(r.RemoteAddr)
	a := b.api.Load()
	s := b.Settings()
	switch {
	case a == nil:
		http.Error(w, "HeimdallDNS ainda iniciando", http.StatusServiceUnavailable)
		return
	case !ip.IsValid() || !b.srv.Allowed(ip):
		http.Error(w, "403", http.StatusForbidden)
		return
	case !s.Enabled:
		http.Error(w, "404", http.StatusNotFound)
		return
	case !b.allowHit(ip, time.Now()):
		http.Error(w, "429", http.StatusTooManyRequests)
		return
	}
	switch {
	case r.URL.Path == "/pedir" && r.Method == http.MethodPost:
		a.blockPageRequest(w, r, ip)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		a.blockPageShow(w, r, ip, s)
	default:
		http.Error(w, "405", http.StatusMethodNotAllowed)
	}
}

func addrFromRemote(remote string) netip.Addr {
	if ap, err := netip.ParseAddrPort(remote); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

// --- motivo em linguagem simples ---------------------------------------------

type lang string

func pageLang(r *http.Request) lang {
	al := strings.ToLower(r.Header.Get("Accept-Language"))
	if al == "" || strings.HasPrefix(al, "pt") {
		return "pt"
	}
	if i := strings.Index(al, "pt"); i >= 0 && (strings.Index(al, "en") < 0 || i < strings.Index(al, "en")) {
		return "pt"
	}
	return "en"
}

// Reason é o motivo do bloqueio para quem não é técnico.
type Reason struct {
	Kind   string // ads, threat, admin, device, group, schedule, pause, web, nrd, isolated, protection
	Title  string
	Detail string
}

var (
	schedRule = regexp.MustCompile(`^horário (.+?): (.*)$`)
	groupRule = regexp.MustCompile(`^grupo (.+?): (.*)$`)
)

// reasonFromRule traduz a regra e a categoria gravadas no bloqueio (histórico
// ou teste) num motivo legível.
func (a *api) reasonFromRule(rule, category string, l lang) Reason {
	tr := func(pt, en string) string {
		if l == "en" {
			return en
		}
		return pt
	}
	rule = strings.TrimSpace(rule)
	// "... (CNAME x)" não muda o motivo.
	if i := strings.LastIndex(rule, " (CNAME "); i > 0 {
		rule = rule[:i]
	}
	switch {
	case category == server.CategoryRebind:
		return Reason{"protection", tr("Proteção da rede", "Network protection"),
			tr("A resposta apontava um site da internet para um aparelho da sua rede, um truque usado em ataques.",
				"The answer pointed an internet site at a device on your network, a trick used in attacks.")}
	case category == server.CategorySignal:
		return Reason{"protection", tr("Configuração da rede", "Network setting"),
			tr("Sinal técnico para o navegador usar o DNS desta rede. Não é um site.",
				"Technical signal so the browser uses this network's DNS. Not a website.")}
	case strings.HasPrefix(category, server.CategoryWebPrefix):
		cat := strings.TrimPrefix(category, server.CategoryWebPrefix)
		return Reason{"web", tr("Categoria bloqueada: ", "Blocked category: ") + webCategoryName(cat),
			tr("O administrador bloqueou esta categoria de sites para esta rede ou para o grupo deste aparelho.",
				"The administrator blocked this category of sites for this network or for this device's group.")}
	case category == server.CategoryNRD:
		return Reason{"nrd", tr("Site muito novo", "Very new site"),
			tr("O endereço foi registrado há poucos dias. Sites recém-criados são comuns em golpes; o bloqueio sai sozinho quando ele fica mais velho.",
				"The address was registered a few days ago. Brand-new sites are common in scams; the block lifts by itself as it ages.")}
	case category == filter.CategoryThreat:
		return Reason{"threat", tr("Possível ameaça", "Possible threat"),
			tr("O endereço está numa lista de sites perigosos (golpe, vírus ou roubo de senhas). Não insista: peça ajuda ao administrador.",
				"The address is on a list of dangerous sites (scams, malware or password theft). Don't insist: ask the administrator.")}
	case rule == "cliente isolado" || strings.HasPrefix(rule, "dispositivo isolado"):
		return Reason{"isolated", tr("Aparelho isolado", "Device isolated"),
			tr("O administrador isolou este aparelho da internet, normalmente por segurança. Fale com ele.",
				"The administrator isolated this device from the internet, usually for safety. Talk to them.")}
	}
	if inner, ok := strings.CutPrefix(rule, "cliente: "); ok {
		rule = inner
		if m := schedRule.FindStringSubmatch(rule); m != nil {
			if m[2] == "pausa" {
				return Reason{"pause", tr("Pausa programada: ", "Scheduled pause: ") + m[1],
					tr("Neste horário a internet deste aparelho fica pausada.", "The internet is paused for this device at this time.")}
			}
			return Reason{"schedule", tr("Regra de horário: ", "Time rule: ") + m[1],
				tr("O administrador bloqueou este endereço neste horário para este aparelho.",
					"The administrator blocked this address at this time for this device.")}
		}
		if m := groupRule.FindStringSubmatch(rule); m != nil {
			return Reason{"group", tr("Regra do grupo ", "Group rule: ") + m[1],
				tr("O administrador bloqueou este endereço para os aparelhos deste grupo.",
					"The administrator blocked this address for the devices in this group.")}
		}
		return Reason{"device", tr("Regra deste aparelho", "Rule for this device"),
			tr("O administrador bloqueou este endereço só para este aparelho.",
				"The administrator blocked this address for this device only.")}
	}
	if a.isUserDeny(rule) {
		return Reason{"admin", tr("Bloqueado pelo administrador", "Blocked by the administrator"),
			tr("O administrador bloqueou este endereço para toda a rede.", "The administrator blocked this address for the whole network.")}
	}
	return Reason{"ads", tr("Propaganda, rastreamento ou telemetria", "Ads, tracking or telemetry"),
		tr("O endereço está numa lista de anúncios, rastreadores e coleta de dados. Normalmente roda em segundo plano e o site funciona sem ele.",
			"The address is on a list of ads, trackers and data collection. It usually runs in the background and the site works without it.")}
}

// reasonFromExplain faz o mesmo a partir do resultado de explain (agora).
func (a *api) reasonFromExplain(ex map[string]any, l lang) Reason {
	rule, _ := ex["rule"].(string)
	source, _ := ex["source"].(string)
	category, _ := ex["category"].(string)
	switch ex["verdict"] {
	case "isolated":
		return a.reasonFromRule("cliente isolado", "", l)
	}
	switch source {
	case "client":
		return a.reasonFromRule("cliente: "+rule, "", l)
	case "webfilter":
		cat, _ := ex["web_category"].(string)
		return a.reasonFromRule(rule, server.CategoryWebPrefix+cat, l)
	case "nrd":
		return a.reasonFromRule(rule, server.CategoryNRD, l)
	}
	return a.reasonFromRule(rule, category, l)
}

var webRule = regexp.MustCompile(`^filtro web ([a-z0-9-]+): `)

// historyCategory: o histórico anterior à 0.2.5 não guarda a categoria;
// deduz pela regra (filtro web) ou pela lista que bloqueia o nome agora.
func (a *api) historyCategory(name string, e querylog.Entry) string {
	if e.Category != "" {
		return e.Category
	}
	if m := webRule.FindStringSubmatch(e.Rule); m != nil {
		return server.CategoryWebPrefix + m[1]
	}
	if a.Filter != nil && !strings.HasPrefix(e.Rule, "cliente: ") {
		if res := a.Filter.Matcher().Match(name); res.Verdict == filter.Blocked {
			return res.Category
		}
	}
	return ""
}

func (a *api) isUserDeny(rule string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "||")
		s = strings.TrimSuffix(s, "^")
		return strings.TrimSuffix(s, ".")
	}
	r := norm(rule)
	if r == "" || a.Filter == nil {
		return false
	}
	_, cfgDeny, _, deny := a.Filter.UserRules()
	return slices.ContainsFunc(append(cfgDeny, deny...), func(d string) bool { return norm(d) == r })
}

func webCategoryName(id string) string {
	for _, c := range webfilter.Catalog {
		if c.ID == id {
			return c.Name
		}
	}
	return id
}

// --- telas ---------------------------------------------------------------------

type pageRecent struct {
	Domain   string
	When     string
	Reason   Reason
	Status   string // "", pending, approved, denied
	CanAsk   bool
	AskLabel string
}

type pageRequest struct {
	Domain string
	When   string
	Status string
	Label  string
}

type pageData struct {
	T          map[string]string
	Lang       string
	Device     string
	IP         string
	Message    string
	Site       string // nome bloqueado que trouxe o aparelho até aqui
	SiteReason *Reason
	SiteStatus string
	SiteCanAsk bool
	Query      string
	QueryMsg   string
	QueryRes   *Reason
	QueryAsk   bool
	QueryState string
	Flash      string
	FlashErr   string
	Recent     []pageRecent
	HistoryOff bool
	Requests   []pageRequest
	Year       int
}

var pageTexts = map[lang]map[string]string{
	"pt": {
		"title": "Por que fui bloqueado?", "site_title": "Este endereço foi bloqueado",
		"device": "Este aparelho", "admin_msg": "Recado do administrador",
		"why": "Motivo", "ask": "Pedir liberação", "note": "Recado (opcional): para que você precisa?",
		"send": "Enviar pedido", "pending": "Pedido enviado: aguardando o administrador",
		"approved": "Liberado pelo administrador (pode levar alguns segundos)", "denied": "Pedido recusado",
		"test": "Testar um endereço", "test_ph": "ex.: site.com.br", "test_btn": "Testar",
		"recent":      "Bloqueios recentes deste aparelho (últimas 24 h)",
		"recent_hint": "Muitos são de propaganda e rastreamento que os sites carregam em segundo plano: eles não fazem falta.",
		"none":        "Nenhum bloqueio nas últimas 24 horas.",
		"history_off": "O histórico de consultas está desligado neste servidor; use o teste acima.",
		"requests":    "Seus pedidos",
		"https_hint":  "Viu um erro do navegador em vez desta página? Em sites https o navegador não mostra a página de bloqueio: abra este endereço para ver o motivo.",
		"when":        "quando", "domain": "endereço", "footer": "Proteção de DNS da rede",
		"not_blocked": "Este endereço não está bloqueado para este aparelho.",
		"invalid":     "Endereço inválido.",
	},
	"en": {
		"title": "Why was I blocked?", "site_title": "This address was blocked",
		"device": "This device", "admin_msg": "Message from the administrator",
		"why": "Reason", "ask": "Ask to unblock", "note": "Message (optional): why do you need it?",
		"send": "Send request", "pending": "Request sent: waiting for the administrator",
		"approved": "Unblocked by the administrator (may take a few seconds)", "denied": "Request declined",
		"test": "Test an address", "test_ph": "e.g. example.com", "test_btn": "Test",
		"recent":      "Recent blocks on this device (last 24 h)",
		"recent_hint": "Many are ads and trackers that sites load in the background: you won't miss them.",
		"none":        "No blocks in the last 24 hours.",
		"history_off": "Query history is turned off on this server; use the test above.",
		"requests":    "Your requests",
		"https_hint":  "Saw a browser error instead of this page? On https sites the browser can't show the block page: open this address to see the reason.",
		"when":        "when", "domain": "address", "footer": "Network DNS protection",
		"not_blocked": "This address is not blocked for this device.",
		"invalid":     "Invalid address.",
	},
}

func statusLabel(t map[string]string, st string) string {
	switch st {
	case store.UnblockPending:
		return t["pending"]
	case store.UnblockApproved:
		return t["approved"]
	case store.UnblockDenied:
		return t["denied"]
	}
	return ""
}

var hostLabel = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

// cleanDomain normaliza um nome digitado ou vindo do Host ("" se inválido).
func cleanDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Host
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 || !strings.Contains(s, ".") {
		return ""
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return ""
	}
	for _, l := range strings.Split(s, ".") {
		if !hostLabel.MatchString(l) {
			return ""
		}
	}
	return s
}

func (a *api) pageClient(ip netip.Addr) *clients.Client {
	if a.Clients == nil {
		return nil
	}
	c, err := a.Clients.Find(ip.String())
	if err != nil {
		return nil
	}
	return c
}

// lastRequests: o pedido mais recente de cada domínio deste IP.
func (a *api) lastRequests(ip netip.Addr) map[string]store.UnblockRequest {
	out := map[string]store.UnblockRequest{}
	rs, err := a.Store.UnblockRequests("", ip.String(), 200)
	if err != nil {
		return out
	}
	for _, r := range rs {
		if _, ok := out[r.Domain]; !ok {
			out[r.Domain] = r
		}
	}
	return out
}

func (a *api) blockPageShow(w http.ResponseWriter, r *http.Request, ip netip.Addr, s BlockPageSettings) {
	l := pageLang(r)
	t := pageTexts[l]
	c := a.pageClient(ip)
	d := pageData{T: t, Lang: string(l), IP: ip.String(), Message: s.Message, Year: time.Now().Year()}
	d.Device = ip.String()
	if c != nil {
		if n := c.Policy().Display; n != "" {
			d.Device = n
		}
	}
	reqs := a.lastRequests(ip)
	stateOf := func(dom string) string {
		if rq, ok := reqs[dom]; ok {
			return rq.Status
		}
		return ""
	}
	if r.URL.Query().Get("ok") == "1" {
		d.Flash = t["pending"]
	}
	if e := r.URL.Query().Get("erro"); e != "" && len(e) < 200 {
		d.FlashErr = e
	}

	// Veio de um nome bloqueado (redirecionamento HTTP)?
	status := http.StatusOK
	if host := cleanDomain(r.Host); host != "" {
		ex := a.explain(host, c)
		if v := ex["verdict"]; v == "blocked" || v == "isolated" {
			rs := a.reasonFromExplain(ex, l)
			d.Site, d.SiteReason = host, &rs
			d.SiteStatus = statusLabel(t, stateOf(host))
			d.SiteCanAsk = v == "blocked" && stateOf(host) != store.UnblockPending
			status = http.StatusForbidden
		}
	}
	if q := r.URL.Query().Get("d"); q != "" {
		d.Query = q
		dom := cleanDomain(q)
		switch {
		case dom == "":
			d.QueryMsg = t["invalid"]
		default:
			d.Query = dom
			ex := a.explain(dom, c)
			if v := ex["verdict"]; v == "blocked" || v == "isolated" {
				rs := a.reasonFromExplain(ex, l)
				d.QueryRes = &rs
				d.QueryState = statusLabel(t, stateOf(dom))
				d.QueryAsk = v == "blocked" && stateOf(dom) != store.UnblockPending
			} else {
				d.QueryMsg = t["not_blocked"]
			}
		}
	}

	if a.Log == nil || !a.Log.StoresQueries() {
		d.HistoryOff = true
	} else {
		now := time.Now()
		es, err := a.Store.History(store.HistoryQuery{
			Filter: querylog.Filter{ClientIP: ip.String(), Statuses: []string{server.StatusBlocked}},
			From:   now.Add(-24 * time.Hour), To: now, Limit: 1000,
		})
		if err == nil {
			seen := map[string]bool{}
			for _, e := range es {
				name := strings.TrimSuffix(e.Name, ".")
				if seen[name] || e.Category == server.CategorySignal {
					continue
				}
				seen[name] = true
				rs := a.reasonFromRule(e.Rule, a.historyCategory(name, e), l)
				st := stateOf(name)
				d.Recent = append(d.Recent, pageRecent{
					Domain: name, When: e.Time.Format("15:04"), Reason: rs, Status: statusLabel(t, st),
					CanAsk: st != store.UnblockPending && st != store.UnblockApproved && rs.Kind != "protection" && rs.Kind != "isolated",
				})
				if len(d.Recent) >= blockPageRecent {
					break
				}
			}
		}
	}
	if rs, err := a.Store.UnblockRequests("", ip.String(), 10); err == nil {
		for _, rq := range rs {
			d.Requests = append(d.Requests, pageRequest{Domain: rq.Domain, When: rq.Created.Format("02/01 15:04"), Status: rq.Status, Label: statusLabel(t, rq.Status)})
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	if err := pageTmpl.Execute(w, d); err != nil {
		a.Logger.Debug("página de bloqueio", "erro", err)
	}
}

// pageSameOrigin recusa formulários enviados de outro site (sem login, a
// verificação de origem é a defesa contra pedidos forjados).
func pageSameOrigin(r *http.Request) bool {
	if sf := r.Header.Get("Sec-Fetch-Site"); sf != "" {
		return sf == "same-origin" || sf == "none"
	}
	o := r.Header.Get("Origin")
	if o == "" {
		return true // navegador antigo ou ferramenta de linha de comando
	}
	u, err := url.Parse(o)
	return err == nil && strings.EqualFold(u.Host, r.Host)
}

func (a *api) blockPageRequest(w http.ResponseWriter, r *http.Request, ip netip.Addr) {
	l := pageLang(r)
	back := func(dom, errMsg string) {
		q := url.Values{}
		if dom != "" {
			q.Set("d", dom)
		}
		if errMsg != "" {
			q.Set("erro", errMsg)
		} else {
			q.Set("ok", "1")
		}
		http.Redirect(w, r, "/?"+q.Encode(), http.StatusSeeOther)
	}
	tr := func(pt, en string) string {
		if l == "en" {
			return en
		}
		return pt
	}
	if !pageSameOrigin(r) {
		http.Error(w, "403", http.StatusForbidden)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := r.ParseForm(); err != nil {
		http.Error(w, "400", http.StatusBadRequest)
		return
	}
	dom := cleanDomain(r.PostForm.Get("d"))
	if dom == "" {
		back("", tr("Endereço inválido.", "Invalid address."))
		return
	}
	c := a.pageClient(ip)
	ex := a.explain(dom, c)
	switch ex["verdict"] {
	case "blocked":
	case "isolated":
		back(dom, tr("Este aparelho está isolado: fale com o administrador.", "This device is isolated: talk to the administrator."))
		return
	default:
		back(dom, tr("Este endereço não está bloqueado para este aparelho.", "This address is not blocked for this device."))
		return
	}
	if n, err := a.Store.CountUnblockRequests(ip.String(), time.Now().Add(-time.Hour)); err != nil || n >= blockPageRequestsPerHour {
		back(dom, tr("Muitos pedidos em pouco tempo. Tente de novo mais tarde.", "Too many requests. Try again later."))
		return
	}
	note := strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\n' || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(r.PostForm.Get("note")))
	if rs := []rune(note); len(rs) > blockPageNoteMax {
		note = string(rs[:blockPageNoteMax])
	}
	rs := a.reasonFromExplain(ex, "pt")
	req := store.UnblockRequest{ClientIP: ip.String(), Domain: dom, Reason: rs.Title, Note: note}
	if c != nil {
		req.ClientID, req.ClientName = c.ID(), c.Policy().Display
	}
	saved, created, err := a.Store.AddUnblockRequest(req)
	if err != nil {
		a.Logger.Error("pedido de liberação", "erro", err)
		back(dom, tr("Não foi possível registrar o pedido.", "Could not save the request."))
		return
	}
	if created {
		who := saved.ClientName
		if who == "" {
			who = saved.ClientIP
		}
		fields := [][2]string{{"Aparelho", who + " (" + saved.ClientIP + ")"}, {"Endereço", dom}, {"Motivo do bloqueio", rs.Title}}
		if note != "" {
			fields = append(fields, [2]string{"Recado", note})
		}
		a.Notify.Send(notify.Event{
			Type: notify.EventUnblock, Severity: notify.SevLow,
			Title:  "Pedido de liberação: " + dom,
			Text:   fmt.Sprintf("%s pediu a liberação de %s. Aprove ou recuse no painel (Pedidos de liberação).", who, dom),
			Fields: fields, Key: "unblock|" + saved.ClientIP + "|" + dom,
		})
		a.Logger.Info("pedido de liberação", "dominio", dom, "aparelho", who, "ip", saved.ClientIP)
	}
	back(dom, "")
}

// --- painel: opções e pedidos ----------------------------------------------------

func (a *api) blockPageRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/blockpage", a.getBlockPage)
	mux.HandleFunc("PUT /api/blockpage", a.putBlockPage)
	mux.HandleFunc("GET /api/unblock-requests", a.listUnblock)
	mux.HandleFunc("POST /api/unblock-requests/{id}/approve", a.decideUnblock(true))
	mux.HandleFunc("POST /api/unblock-requests/{id}/deny", a.decideUnblock(false))
}

func (a *api) getBlockPage(w http.ResponseWriter, _ *http.Request) {
	out := map[string]any{"available": a.BlockPage != nil}
	if a.BlockPage != nil {
		out["settings"] = a.BlockPage.Settings()
		for k, v := range a.BlockPage.status() {
			out[k] = v
		}
		out["redirect_active"] = a.Server.BlockRedirect()
	}
	writeJSON(w, http.StatusOK, out)
}

func (a *api) putBlockPage(w http.ResponseWriter, r *http.Request) {
	if a.BlockPage == nil {
		writeErr(w, http.StatusConflict, errors.New("página de bloqueio desligada no arquivo de configuração (block_page.listen)"))
		return
	}
	var body BlockPageSettings
	if !readJSON(w, r, &body) {
		return
	}
	body.Message = strings.TrimSpace(body.Message)
	if len([]rune(body.Message)) > 500 {
		writeErr(w, http.StatusBadRequest, errors.New("recado: no máximo 500 caracteres"))
		return
	}
	if err := a.Store.SetJSON(BlockPageKey, body); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.BlockPage.apply(body)
	a.audit(r, "blockpage.update", "", map[string]any{"enabled": body.Enabled, "redirect_http": body.RedirectHTTP}, nil)
	a.getBlockPage(w, r)
}

func (a *api) listUnblock(w http.ResponseWriter, r *http.Request) {
	_, _ = a.Store.PurgeUnblockRequests(time.Now().AddDate(0, 0, -90))
	st := r.URL.Query().Get("status")
	if st != "" && st != store.UnblockPending && st != store.UnblockApproved && st != store.UnblockDenied {
		writeErr(w, http.StatusBadRequest, errors.New("status: use pending, approved ou denied"))
		return
	}
	rs, err := a.Store.UnblockRequests(st, "", intParam(r, "limit", 100))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	pending, _ := a.Store.UnblockRequests(store.UnblockPending, "", 500)
	writeJSON(w, http.StatusOK, map[string]any{"requests": rs, "pending": len(pending)})
}

func (a *api) decideUnblock(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var id int64
		if _, err := fmt.Sscan(r.PathValue("id"), &id); err != nil {
			writeErr(w, http.StatusBadRequest, errors.New("id inválido"))
			return
		}
		var body struct {
			Scope string `json:"scope"` // client ou all
		}
		if r.ContentLength != 0 && !readJSON(w, r, &body) {
			return
		}
		req, err := a.Store.UnblockRequest(id)
		if err != nil || req.Status != store.UnblockPending {
			writeErr(w, http.StatusNotFound, store.ErrNotPending)
			return
		}
		status, scope := store.UnblockDenied, ""
		if approve {
			status, scope = store.UnblockApproved, body.Scope
			switch scope {
			case "client":
				c, err := a.Clients.Find(req.ClientID)
				if req.ClientID == "" || err != nil {
					writeErr(w, http.StatusConflict, errors.New("o aparelho não está mais na lista: libere para todos"))
					return
				}
				err = a.Clients.Update(c, func(s *clients.Settings) error {
					if !slices.Contains(s.Allow, req.Domain) {
						s.Allow = append(s.Allow, req.Domain)
					}
					return nil
				})
				if err != nil {
					writeErr(w, http.StatusBadRequest, err)
					return
				}
			case "all":
				_, _, allow, deny := a.Filter.UserRules()
				deny = slices.DeleteFunc(deny, func(s string) bool { return strings.EqualFold(s, req.Domain) })
				if !slices.Contains(allow, req.Domain) {
					allow = append(allow, req.Domain)
				}
				if err := a.saveRules(allow, deny); err != nil {
					writeErr(w, http.StatusBadRequest, err)
					return
				}
			default:
				writeErr(w, http.StatusBadRequest, errors.New("scope: use client (só este aparelho) ou all (todos)"))
				return
			}
		}
		by := "admin"
		if p := a.who(r); p != nil {
			by = p.Actor()
		}
		if err := a.Store.DecideUnblockRequest(id, status, scope, by, time.Now()); err != nil {
			writeErr(w, http.StatusConflict, err)
			return
		}
		a.audit(r, "unblock."+map[bool]string{true: "approve", false: "deny"}[approve], req.Domain,
			map[string]any{"id": id, "client": req.ClientName, "ip": req.ClientIP, "scope": scope}, nil)
		req, _ = a.Store.UnblockRequest(id)
		writeJSON(w, http.StatusOK, req)
	}
}

// --- HTML ------------------------------------------------------------------------

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="{{.Lang}}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{{if .Site}}{{.T.site_title}}{{else}}{{.T.title}}{{end}} · HeimdallDNS</title>
<style>
:root{color-scheme:dark;--bg:#070b12;--card:#0f1724;--line:#1f2a3b;--ink:#e6edf6;--muted:#8a97ab;--accent:#5fb3ff;--good:#3fcf8e;--warn:#f2c14e;--bad:#ff6b6b}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(1200px 500px at 50% -200px,#13243d,var(--bg));color:var(--ink);font:15px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:760px;margin:0 auto;padding:28px 18px 40px}
header{display:flex;align-items:center;gap:12px;margin-bottom:22px}
header svg{flex:none}header b{font-size:17px;letter-spacing:.3px}header span{display:block;color:var(--muted);font-size:12px}
h1{font-size:24px;margin:0 0 6px}h2{font-size:15px;margin:0 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;margin:14px 0}
.site{border-color:#5a2a32;background:linear-gradient(180deg,#1d1219,var(--card))}
.dom{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
.big{font-size:20px}.muted{color:var(--muted);font-size:13px}
.tag{display:inline-block;font-size:12px;padding:2px 8px;border-radius:99px;border:1px solid var(--line);color:var(--muted)}
.k-threat{color:var(--bad);border-color:#6b2a2a}.k-ads{color:var(--muted)}.k-web,.k-group,.k-schedule,.k-pause,.k-device,.k-admin{color:var(--warn);border-color:#5c4a1c}.k-nrd{color:var(--warn)}
.ok{color:var(--good)}.err{color:var(--bad)}
form{margin:10px 0 0}input,textarea{width:100%;background:#0a111c;border:1px solid var(--line);border-radius:10px;color:var(--ink);padding:9px 11px;font:inherit}
textarea{min-height:64px;resize:vertical}button{background:var(--accent);color:#04111f;border:0;border-radius:10px;padding:9px 14px;font:inherit;font-weight:600;cursor:pointer;margin-top:8px}
button.small{padding:5px 10px;font-size:13px;margin:0}
.row{display:flex;gap:8px}.row input{flex:1}.row button{margin:0}
table{width:100%;border-collapse:collapse}td{padding:9px 6px;border-top:1px solid var(--line);vertical-align:top}
td.when{color:var(--muted);white-space:nowrap;width:1%}details summary{cursor:pointer;color:var(--accent);font-size:13px}
.msg{border-left:3px solid var(--accent);padding:8px 12px;background:#0b1626;border-radius:6px}
footer{margin-top:26px;color:var(--muted);font-size:12px;text-align:center}
</style></head><body><main>
<header><svg width="40" height="40" viewBox="0 0 40 40" aria-hidden="true"><path d="M20 3 6 8v11c0 9 6 15 14 18 8-3 14-9 14-18V8z" fill="#10233d" stroke="#5fb3ff" stroke-width="1.6"/><path d="M20 12v16M14 18l6-6 6 6" fill="none" stroke="#5fb3ff" stroke-width="2" stroke-linecap="round"/></svg>
<div><b>HeimdallDNS</b><span>{{.T.footer}}</span></div></header>

{{if .Flash}}<div class="card ok">{{.Flash}}</div>{{end}}
{{if .FlashErr}}<div class="card err">{{.FlashErr}}</div>{{end}}

{{if .Site}}
<div class="card site">
<h1>{{.T.site_title}}</h1>
<p class="dom big">{{.Site}}</p>
<p><span class="tag k-{{.SiteReason.Kind}}">{{.SiteReason.Title}}</span></p>
<p>{{.SiteReason.Detail}}</p>
{{if .SiteStatus}}<p class="ok">{{.SiteStatus}}</p>{{end}}
{{if .SiteCanAsk}}<form method="post" action="/pedir"><input type="hidden" name="d" value="{{.Site}}">
<label class="muted" for="n1">{{.T.note}}</label><textarea id="n1" name="note" maxlength="300"></textarea>
<button type="submit">{{.T.ask}}</button></form>{{end}}
</div>
{{else}}
<h1>{{.T.title}}</h1>
{{end}}

<p class="muted">{{.T.device}}: <b>{{.Device}}</b> ({{.IP}})</p>
{{if .Message}}<div class="card msg"><div class="muted">{{.T.admin_msg}}</div>{{.Message}}</div>{{end}}

<div class="card">
<h2>{{.T.test}}</h2>
<form method="get" action="/" class="row"><input name="d" value="{{.Query}}" placeholder="{{.T.test_ph}}" autocomplete="off" spellcheck="false"><button type="submit">{{.T.test_btn}}</button></form>
{{if .QueryMsg}}<p class="muted">{{.QueryMsg}}</p>{{end}}
{{with .QueryRes}}<p><span class="dom">{{$.Query}}</span> <span class="tag k-{{.Kind}}">{{.Title}}</span></p><p>{{.Detail}}</p>{{end}}
{{if .QueryState}}<p class="ok">{{.QueryState}}</p>{{end}}
{{if .QueryAsk}}<form method="post" action="/pedir"><input type="hidden" name="d" value="{{.Query}}">
<label class="muted" for="n2">{{.T.note}}</label><textarea id="n2" name="note" maxlength="300"></textarea>
<button type="submit">{{.T.ask}}</button></form>{{end}}
</div>

{{if .Requests}}<div class="card"><h2>{{.T.requests}}</h2><table>
{{range .Requests}}<tr><td class="when">{{.When}}</td><td class="dom">{{.Domain}}</td><td class="{{if eq .Status "approved"}}ok{{else if eq .Status "denied"}}err{{else}}muted{{end}}">{{.Label}}</td></tr>{{end}}
</table></div>{{end}}

<div class="card">
<h2>{{.T.recent}}</h2>
{{if .HistoryOff}}<p class="muted">{{.T.history_off}}</p>
{{else if not .Recent}}<p class="muted">{{.T.none}}</p>
{{else}}<p class="muted">{{.T.recent_hint}}</p><table>
{{range .Recent}}<tr><td class="when">{{.When}}</td><td><div class="dom">{{.Domain}}</div>
<span class="tag k-{{.Reason.Kind}}">{{.Reason.Title}}</span>
{{if .Status}}<div class="muted">{{.Status}}</div>{{end}}
{{if .CanAsk}}<details><summary>{{$.T.ask}}</summary><p class="muted">{{.Reason.Detail}}</p>
<form method="post" action="/pedir"><input type="hidden" name="d" value="{{.Domain}}"><textarea name="note" maxlength="300" placeholder="{{$.T.note}}"></textarea><button class="small" type="submit">{{$.T.send}}</button></form></details>{{end}}
</td></tr>{{end}}
</table>{{end}}
</div>

<p class="muted">{{.T.https_hint}}</p>
<footer>HeimdallDNS · {{.Year}}</footer>
</main></body></html>`))
