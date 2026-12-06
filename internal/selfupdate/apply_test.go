// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type fakeRelease struct {
	tag     string
	pkg     []byte
	sumsFor []byte // conteúdo que vai no checksums.txt (nil = o do pkg)
}

func (f *fakeRelease) server(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v := strings.TrimPrefix(f.tag, "v")
		switch r.URL.Path {
		case "/latest":
			fmt.Fprintf(w, `{"tag_name":%q}`, f.tag)
		case "/dl/" + f.tag + "/checksums.txt":
			c := f.pkg
			if f.sumsFor != nil {
				c = f.sumsFor
			}
			h := sha256.Sum256(c)
			fmt.Fprintf(w, "%s  heimdalldns_%s_amd64.deb\n", hex.EncodeToString(h[:]), v)
		case "/dl/" + f.tag + "/checksums.txt.pem", "/dl/" + f.tag + "/checksums.txt.sig":
			w.Write([]byte("x"))
		case "/dl/" + f.tag + "/heimdalldns_" + v + "_amd64.deb":
			w.Write(f.pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testRunner(t *testing.T, srv *httptest.Server, verify error) (*Runner, *[]string) {
	dir := t.TempDir()
	req := filepath.Join(t.TempDir(), RequestName)
	if err := WriteRequest(filepath.Dir(req), "admin\x1b[31m (painel)"); err != nil {
		t.Fatal(err)
	}
	var ran []string
	r := &Runner{
		Current: "0.2.0", Dir: dir, RequestPath: req,
		APIURL: srv.URL + "/latest", Downloads: srv.URL + "/dl", Arch: "amd64", Client: srv.Client(),
		Detect: func(context.Context) (string, error) { return FormatDeb, nil },
		Verify: func(_, _, _ []byte, v string) error { return verify },
		Run: func(_ context.Context, out io.Writer, name string, args ...string) error {
			ran = append(ran, name+" "+strings.Join(args, " "))
			fmt.Fprintln(out, "Setting up heimdalldns ...")
			return nil
		},
		ServiceActive: func(context.Context) bool { return true },
		DNSAddrs:      []string{"127.0.0.1:53"},
		DNSReady:      func(context.Context, string) bool { return true },
	}
	return r, &ran
}

func TestApplySuccess(t *testing.T) {
	srv := (&fakeRelease{tag: "v0.2.1", pkg: []byte("pacote")}).server(t)
	r, ran := testRunner(t, srv, nil)
	if err := r.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	st := ReadStatus(r.Dir)
	if st.State != StateSuccess || st.From != "0.2.0" || st.To != "0.2.1" || st.Format != FormatDeb || st.Finished.IsZero() {
		t.Errorf("status = %+v", st)
	}
	if st.RequestedBy != "admin[31m (painel)" {
		t.Errorf("pedido sem os caracteres de controle: %q", st.RequestedBy)
	}
	if _, err := os.Stat(r.RequestPath); !errors.Is(err, os.ErrNotExist) {
		t.Error("o pedido deveria ser apagado")
	}
	if len(*ran) != 1 || !strings.HasPrefix((*ran)[0], "apt-get install -y") || !strings.HasSuffix((*ran)[0], "heimdalldns_0.2.1_amd64.deb") {
		t.Errorf("comando = %q", *ran)
	}
	log, off, _ := ReadLog(r.Dir, 0)
	for _, want := range []string{"Assinatura válida", "SHA-256 confere", "Setting up heimdalldns", "Concluído"} {
		if !strings.Contains(log, want) {
			t.Errorf("log sem %q:\n%s", want, log)
		}
	}
	if more, off2, _ := ReadLog(r.Dir, off); more != "" || off2 != off {
		t.Errorf("leitura incremental: %q %d", more, off2)
	}
	entries, _ := os.ReadDir(r.Dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "baixando-") {
			t.Error("pasta temporária ficou")
		}
	}
}

func TestApplyWithoutRequestDoesNothing(t *testing.T) {
	srv := (&fakeRelease{tag: "v0.2.1", pkg: []byte("pacote")}).server(t)
	r, ran := testRunner(t, srv, nil)
	if err := r.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	before, _, _ := ReadLog(r.Dir, 0)
	// Segundo disparo sem pedido: não roda e não apaga o log anterior.
	if err := r.Apply(t.Context()); err != nil || len(*ran) != 1 {
		t.Fatalf("err=%v comandos=%v", err, *ran)
	}
	if after, _, _ := ReadLog(r.Dir, 0); after != before {
		t.Error("log anterior apagado")
	}
	// Pedido trocado por link simbólico: ignorado.
	os.Symlink("/etc/passwd", r.RequestPath)
	if err := r.Apply(t.Context()); err != nil || len(*ran) != 1 {
		t.Errorf("link: err=%v comandos=%v", err, *ran)
	}
}

func TestApplyUpToDate(t *testing.T) {
	srv := (&fakeRelease{tag: "v0.2.0", pkg: []byte("x")}).server(t)
	r, ran := testRunner(t, srv, nil)
	if err := r.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := ReadStatus(r.Dir); st.State != StateUpToDate || len(*ran) != 0 {
		t.Errorf("status = %+v, comandos = %v", st, *ran)
	}
}

func TestApplyRefusesBadSignatureOrChecksum(t *testing.T) {
	srv := (&fakeRelease{tag: "v0.2.1", pkg: []byte("pacote")}).server(t)
	r, ran := testRunner(t, srv, errors.New("assinatura do checksums.txt não confere"))
	if err := r.Apply(t.Context()); err == nil || len(*ran) != 0 {
		t.Fatalf("assinatura ruim: err=%v comandos=%v", err, *ran)
	}
	if st := ReadStatus(r.Dir); st.State != StateFailed || !strings.Contains(st.Error, "assinatura") {
		t.Errorf("status = %+v", st)
	}

	srv2 := (&fakeRelease{tag: "v0.2.1", pkg: []byte("pacote adulterado"), sumsFor: []byte("pacote")}).server(t)
	r2, ran2 := testRunner(t, srv2, nil)
	if err := r2.Apply(t.Context()); err == nil || !strings.Contains(err.Error(), "SHA-256") || len(*ran2) != 0 {
		t.Fatalf("checksum ruim: err=%v comandos=%v", err, *ran2)
	}
}

func TestAssetNames(t *testing.T) {
	for _, c := range []struct{ f, a, want string }{
		{FormatDeb, "amd64", "heimdalldns_0.3.0_amd64.deb"},
		{FormatDeb, "arm", "heimdalldns_0.3.0_armhf.deb"},
		{FormatRPM, "arm64", "heimdalldns-0.3.0-1.aarch64.rpm"},
		{FormatArch, "amd64", "heimdalldns-0.3.0-1-x86_64.pkg.tar.zst"},
	} {
		if got, err := assetName(c.f, c.a, "0.3.0"); err != nil || got != c.want {
			t.Errorf("%s/%s = %q %v", c.f, c.a, got, err)
		}
	}
	if _, err := assetName(FormatDeb, "riscv64", "0.3.0"); err == nil {
		t.Error("arquitetura sem pacote deveria falhar")
	}
}

func TestApplyWaitsForDNS(t *testing.T) {
	srv := (&fakeRelease{tag: "v0.2.1", pkg: []byte("pacote")}).server(t)
	r, _ := testRunner(t, srv, nil)
	var tries int
	r.DNSReady = func(context.Context, string) bool { tries++; return tries >= 3 }
	if err := r.Apply(t.Context()); err != nil {
		t.Fatal(err)
	}
	log, _, _ := ReadLog(r.Dir, 0)
	iDNS, iDone := strings.Index(log, "DNS respondendo em 127.0.0.1:53"), strings.Index(log, "Concluído")
	if tries != 3 || iDNS < 0 || iDone < iDNS {
		t.Errorf("tentativas=%d; o log deveria mostrar o DNS respondendo antes de concluir:\n%s", tries, log)
	}
}

func TestApplyFailsWhenDNSNeverAnswers(t *testing.T) {
	srv := (&fakeRelease{tag: "v0.2.1", pkg: []byte("pacote")}).server(t)
	r, _ := testRunner(t, srv, nil)
	r.DNSReady = func(context.Context, string) bool { return false }
	ctx, cancel := context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	if err := r.Apply(ctx); err == nil {
		t.Fatal("sem resposta do DNS não pode dar sucesso")
	}
	if st := ReadStatus(r.Dir); st.State != StateFailed {
		t.Errorf("status = %+v", st)
	}
}

func TestProbeAddrs(t *testing.T) {
	got := probeAddrs([]string{":53", "0.0.0.0:5353", "[::]:53", "192.168.1.253:53", "lixo"})
	want := []string{"127.0.0.1:53", "127.0.0.1:5353", "[::1]:53", "192.168.1.253:53"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("probeAddrs = %v", got)
	}
	if got := probeAddrs(nil); len(got) != 1 || got[0] != "127.0.0.1:53" {
		t.Errorf("padrão = %v", got)
	}
}

func TestDNSAnswersRealServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		r := new(dns.Msg)
		r.SetRcode(m, dns.RcodeNameError) // qualquer resposta serve
		w.WriteMsg(r)
	})}
	go s.ActivateAndServe()
	defer s.Shutdown()
	if !dnsAnswers(t.Context(), pc.LocalAddr().String()) {
		t.Error("servidor respondendo não foi reconhecido")
	}
	closed, _ := net.ListenPacket("udp", "127.0.0.1:0")
	addr := closed.LocalAddr().String()
	closed.Close()
	if dnsAnswers(t.Context(), addr) {
		t.Error("porta fechada não pode contar como DNS respondendo")
	}
}
