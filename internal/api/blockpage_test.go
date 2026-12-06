// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package api

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ugoneiva/HeimdallDNS/internal/clients"
	"github.com/ugoneiva/HeimdallDNS/internal/filter"
	"github.com/ugoneiva/HeimdallDNS/internal/querylog"
	"github.com/ugoneiva/HeimdallDNS/internal/server"
	"github.com/ugoneiva/HeimdallDNS/internal/store"
)

type pageEnv struct {
	p    *panel
	bp   *BlockPage
	page *httptest.Server
	st   *store.Store
	dev  *clients.Client
	srv  *server.Server
}

func newPageEnv(t *testing.T) *pageEnv {
	t.Helper()
	srv := server.New(server.Options{Allowed: []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}})
	bp := NewBlockPage(srv, BlockPageSettings{Enabled: true})
	var st *store.Store
	p := newPanelWith(t, func(d *Deps) {
		d.BlockPage, d.Server, st = bp, srv, d.Store
		d.Log = querylog.New(querylog.Options{Sink: d.Store, StoreQueries: true, Retention: time.Hour, StatsRetention: time.Hour})
	})
	dir := t.TempDir()
	ads, threat := filepath.Join(dir, "ads.txt"), filepath.Join(dir, "threat.txt")
	os.WriteFile(ads, []byte("||tracker.test^\n"), 0o644)
	os.WriteFile(threat, []byte("||malware.test^\n"), 0o644)
	p.flt.SetUser([]filter.ListSpec{
		{ID: 1, Name: "Anúncios", URL: ads, Enabled: true},
		{ID: 2, Name: "Ameaças", URL: threat, Enabled: true, Category: filter.CategoryThreat},
	}, nil, []string{"proibido.test"})
	p.flt.Apply(t.Context())

	dev := p.reg.Observe(netip.MustParseAddr("127.0.0.1"), time.Now())
	p.reg.Update(dev, func(s *clients.Settings) error { s.Name = "Notebook da Ana"; return nil })

	now := time.Now()
	var es []querylog.Entry
	for i, n := range []struct{ name, rule, cat string }{
		{"tracker.test", "||tracker.test^", ""},
		{"proibido.test", "proibido.test", ""},
		{"malware.test", "||malware.test^", ""}, // histórico antigo, sem categoria: deduz pela lista
		{"cassino.test", "filtro web apostas: ||cassino.test^", ""},
		{"use-application-dns.net", "sinal", server.CategorySignal},
		{"tracker.test", "||tracker.test^", ""}, // repetido: aparece uma vez
	} {
		es = append(es, querylog.Entry{Time: now.Add(-time.Duration(i) * time.Minute), ClientIP: "127.0.0.1", ClientID: dev.ID(),
			Name: n.name + ".", Type: "A", Status: server.StatusBlocked, Rcode: "NOERROR", Rule: n.rule, Category: n.cat})
	}
	if err := st.InsertQueries(es); err != nil {
		t.Fatal(err)
	}
	page := httptest.NewServer(bp)
	t.Cleanup(page.Close)
	return &pageEnv{p: p, bp: bp, page: page, st: st, dev: dev, srv: srv}
}

// get abre a página como um navegador (Host opcional = site bloqueado).
func (e *pageEnv) get(t *testing.T, path, host string, hdr ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", e.page.URL+path, nil)
	if host != "" {
		req.Host = host
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func (e *pageEnv) ask(t *testing.T, dom, note, origin string) (int, string) {
	t.Helper()
	form := url.Values{"d": {dom}, "note": {note}}
	req, _ := http.NewRequest("POST", e.page.URL+"/pedir", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultTransport.RoundTrip(req) // sem seguir o redirecionamento
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode, resp.Header.Get("Location")
}

func TestBlockPageHome(t *testing.T) {
	e := newPageEnv(t)
	code, body := e.get(t, "/", "")
	if code != 200 {
		t.Fatalf("home: %d", code)
	}
	for _, want := range []string{"Por que fui bloqueado?", "Notebook da Ana", "tracker.test", "Propaganda, rastreamento ou telemetria",
		"proibido.test", "Bloqueado pelo administrador", "malware.test", "Possível ameaça", "Categoria bloqueada: Apostas"} {
		if !strings.Contains(body, want) {
			t.Errorf("home sem %q", want)
		}
	}
	if strings.Count(body, `<div class="dom">tracker.test</div>`) != 1 {
		t.Error("domínio repetido deveria aparecer uma vez")
	}
	if strings.Contains(body, "use-application-dns.net") {
		t.Error("domínio-sinal não é site: fica fora da lista")
	}
	// Teste de um endereço.
	if _, body := e.get(t, "/?d=https://www.tracker.test/x", ""); !strings.Contains(body, "Propaganda") || !strings.Contains(body, `value="www.tracker.test"`) {
		t.Error("teste de endereço com URL colada")
	}
	if _, body := e.get(t, "/?d=livre.test", ""); !strings.Contains(body, "não está bloqueado") {
		t.Error("endereço liberado")
	}
	// Inglês pelo navegador.
	if _, body := e.get(t, "/", "", "Accept-Language", "en-US,en;q=0.9"); !strings.Contains(body, "Why was I blocked?") {
		t.Error("página em inglês")
	}
	// HTML escapado: nada do Host vira marcação.
	if _, body := e.get(t, "/?d=%3Cscript%3E.test", ""); strings.Contains(body, "<script>") {
		t.Error("entrada sem escape")
	}
}

func TestBlockPageSiteFromRedirect(t *testing.T) {
	e := newPageEnv(t)
	code, body := e.get(t, "/qualquer/caminho", "ads.tracker.test")
	if code != http.StatusForbidden || !strings.Contains(body, "Este endereço foi bloqueado") || !strings.Contains(body, "ads.tracker.test") {
		t.Fatalf("site bloqueado: %d", code)
	}
	if !strings.Contains(body, `name="d" value="ads.tracker.test"`) {
		t.Error("botão de pedir liberação do site")
	}
	// Nome não bloqueado que aponta para cá (ex.: heimdall.lan) = página inicial.
	if code, body := e.get(t, "/", "heimdall.lan"); code != 200 || strings.Contains(body, "Este endereço foi bloqueado") {
		t.Errorf("nome do próprio servidor: %d", code)
	}
}

func TestBlockPageRequestFlow(t *testing.T) {
	e := newPageEnv(t)
	origin := e.page.URL

	// Pedido forjado de outro site.
	if code, _ := e.ask(t, "tracker.test", "", "http://malicioso.example"); code != http.StatusForbidden {
		t.Errorf("origem de fora: %d", code)
	}
	// Endereço que não está bloqueado.
	if code, loc := e.ask(t, "livre.test", "", origin); code != http.StatusSeeOther || !strings.Contains(loc, "erro=") {
		t.Errorf("liberado: %d %s", code, loc)
	}
	code, loc := e.ask(t, "tracker.test", "preciso para o trabalho\x07", origin)
	if code != http.StatusSeeOther || !strings.Contains(loc, "ok=1") {
		t.Fatalf("pedido: %d %s", code, loc)
	}
	e.ask(t, "tracker.test", "de novo", origin) // não duplica
	rs, _ := e.st.UnblockRequests(store.UnblockPending, "", 10)
	if len(rs) != 1 || rs[0].Note != "preciso para o trabalho" || rs[0].ClientName != "Notebook da Ana" ||
		rs[0].Reason != "Propaganda, rastreamento ou telemetria" {
		t.Fatalf("pedidos = %+v", rs)
	}
	if _, body := e.get(t, "/", ""); !strings.Contains(body, "aguardando o administrador") {
		t.Error("página deveria mostrar o pedido pendente")
	}

	// Painel: lista e aprova só para o aparelho.
	auth := []string{"Authorization", "Bearer segredo"}
	_, out := e.p.do(t, "GET", "/api/unblock-requests?status=pending", "", auth...)
	if out["pending"] != float64(1) {
		t.Fatalf("lista: %v", out)
	}
	id := rs[0].ID
	if r, out := e.p.do(t, "POST", "/api/unblock-requests/"+i64(id)+"/approve", `{"scope":"talvez"}`, auth...); r.StatusCode != 400 {
		t.Errorf("escopo inválido: %d %v", r.StatusCode, out)
	}
	if r, out := e.p.do(t, "POST", "/api/unblock-requests/"+i64(id)+"/approve", `{"scope":"client"}`, auth...); r.StatusCode != 200 || out["status"] != "approved" {
		t.Fatalf("aprovar: %d %v", r.StatusCode, out)
	}
	if v := e.p.api.explain("tracker.test", e.dev)["verdict"]; v != "allowed" {
		t.Errorf("depois de aprovar para o aparelho: %v", v)
	}
	if v := e.p.api.explain("tracker.test", nil)["verdict"]; v != "blocked" {
		t.Errorf("os outros aparelhos continuam bloqueados: %v", v)
	}
	if r, _ := e.p.do(t, "POST", "/api/unblock-requests/"+i64(id)+"/deny", "", auth...); r.StatusCode != 404 {
		t.Error("pedido já decidido não pode mudar")
	}

	// Outro pedido, aprovado para todos.
	e.ask(t, "proibido.test", "", origin)
	rs, _ = e.st.UnblockRequests(store.UnblockPending, "", 10)
	if r, _ := e.p.do(t, "POST", "/api/unblock-requests/"+i64(rs[0].ID)+"/approve", `{"scope":"all"}`, auth...); r.StatusCode != 200 {
		t.Fatal("aprovar para todos")
	}
	if v := e.p.api.explain("proibido.test", nil)["verdict"]; v != "allowed" {
		t.Errorf("liberado para todos: %v", v)
	}
	_, _, allow, deny := e.p.flt.UserRules()
	if len(deny) != 0 || len(allow) != 1 {
		t.Errorf("regras: allow %v deny %v", allow, deny)
	}

	// Limite por hora.
	for i := range 5 {
		e.ask(t, "x"+i64(int64(i))+".malware.test", "", origin)
	}
	if _, loc := e.ask(t, "y.malware.test", "", origin); !strings.Contains(loc, "erro=") {
		t.Error("limite de pedidos por hora")
	}
}

func TestBlockPageGuards(t *testing.T) {
	e := newPageEnv(t)
	// Desafio do Let's Encrypt na mesma porta, mesmo com a página desligada.
	e.bp.SetHTTP01("/.well-known/acme-challenge/abc", "abc.chave")
	e.bp.apply(BlockPageSettings{Enabled: false})
	if code, body := e.get(t, "/.well-known/acme-challenge/abc", "dns.exemplo.com"); code != 200 || body != "abc.chave" {
		t.Errorf("ACME: %d %q", code, body)
	}
	if code, _ := e.get(t, "/", ""); code != 404 {
		t.Errorf("página desligada: %d", code)
	}
	// Fora das redes permitidas do DNS.
	e.bp.apply(BlockPageSettings{Enabled: true})
	other := NewBlockPage(server.New(server.Options{Allowed: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}), BlockPageSettings{Enabled: true})
	other.api.Store(e.p.api)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/", nil)
	req.RemoteAddr = "127.0.0.1:5555"
	other.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("fora da rede: %d", rec.Code)
	}

	// Painel: o redirecionamento só liga com a página no ar.
	auth := []string{"Authorization", "Bearer segredo"}
	_, out := e.p.do(t, "PUT", "/api/blockpage", `{"enabled":true,"redirect_http":true,"message":"Dúvidas? Fale com a Ana."}`, auth...)
	if out["redirect_active"] != false {
		t.Errorf("sem escuta, o redirecionamento não pode ligar: %v", out)
	}
	if _, body := e.get(t, "/", ""); !strings.Contains(body, "Dúvidas? Fale com a Ana.") {
		t.Error("recado do administrador")
	}
}

func i64(n int64) string { return strconv.FormatInt(n, 10) }
