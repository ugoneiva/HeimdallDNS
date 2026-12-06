// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package selfupdate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/miekg/dns"

	"github.com/ugoneiva/HeimdallDNS/internal/updates"
)

// Formatos de pacote suportados.
const (
	FormatDeb  = "deb"
	FormatRPM  = "rpm"
	FormatArch = "archlinux"
)

// Runner é o executor que roda como root (heimdalldns update-apply). Os campos
// de função existem para os testes; New preenche os de verdade.
type Runner struct {
	Current     string // versão instalada (a do próprio binário)
	Dir         string // StatusDir
	RequestPath string // <data_dir>/update-request
	APIURL      string // última versão publicada
	Downloads   string // base dos downloads (…/releases/download)
	Arch        string // runtime.GOARCH
	Client      *http.Client

	Detect        func(ctx context.Context) (string, error)
	Verify        func(sums, cert, sig []byte, version string) error
	Run           func(ctx context.Context, out io.Writer, name string, args ...string) error
	ServiceActive func(ctx context.Context) bool
	// DNSAddrs são os endereços onde o DNS deve responder depois de
	// reiniciar (os de dns.listen, já trocados para o loopback); DNSReady
	// diz se um deles respondeu a uma consulta.
	DNSAddrs []string
	DNSReady func(ctx context.Context, addr string) bool

	mu  sync.Mutex
	log *os.File
	st  Status
}

// NewRunner monta o executor de verdade. listen são os endereços de
// dns.listen da configuração (vazio = :53).
func NewRunner(current, dataDir string, listen []string) *Runner {
	return &Runner{
		Current: current, Dir: StatusDir, RequestPath: filepath.Join(dataDir, RequestName),
		APIURL:    updates.DefaultURL,
		Downloads: "https://github.com/" + Repo + "/releases/download",
		Arch:      runtime.GOARCH,
		Client:    &http.Client{Timeout: 5 * time.Minute},
		Detect:    detectFormat,
		Verify:    VerifyChecksums,
		Run:       runCmd,
		ServiceActive: func(ctx context.Context) bool {
			return exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", "heimdalldns").Run() == nil
		},
		DNSAddrs: probeAddrs(listen),
		DNSReady: dnsAnswers,
	}
}

// probeAddrs troca os endereços de escuta por onde dá para consultar daqui:
// ":53", "0.0.0.0:53" e "[::]:53" viram o loopback; um IP específico fica.
func probeAddrs(listen []string) []string {
	if len(listen) == 0 {
		listen = []string{":53"}
	}
	var out []string
	for _, l := range listen {
		host, port, err := net.SplitHostPort(l)
		if err != nil {
			continue
		}
		switch host {
		case "", "0.0.0.0":
			host = "127.0.0.1"
		case "::":
			host = "::1"
		}
		out = append(out, net.JoinHostPort(host, port))
	}
	return out
}

// dnsAnswers manda uma consulta e aceita qualquer resposta (até um erro de
// DNS): o que importa é o serviço estar ouvindo e respondendo.
func dnsAnswers(ctx context.Context, addr string) bool {
	m := new(dns.Msg)
	m.SetQuestion("heimdalldns-update.localhost.", dns.TypeA)
	c := &dns.Client{Timeout: time.Second}
	r, _, err := c.ExchangeContext(ctx, m, addr)
	return err == nil && r != nil && r.Id == m.Id
}

// Apply faz a atualização inteira e grava o log e o estado em Dir.
func (r *Runner) Apply(ctx context.Context) error {
	// Sem pedido (disparo à toa do systemd, ou repetido): não faz nada e não
	// apaga o log da última atualização.
	who, ok := r.takeRequest()
	if !ok {
		return nil
	}
	if err := os.MkdirAll(r.Dir, 0o755); err != nil {
		return err
	}
	// O diretório é do root: abrir sem seguir links e truncar é seguro.
	f, err := os.OpenFile(filepath.Join(r.Dir, logFile), os.O_CREATE|os.O_TRUNC|os.O_WRONLY|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	r.log = f
	defer f.Close()

	r.st = Status{State: StateRunning, From: r.Current, Started: time.Now(), RequestedBy: who}
	r.save()
	if who == "" {
		who = "?"
	}
	r.logf("Atualização do HeimdallDNS pedida pelo painel (%s). Versão em uso: %s", who, r.Current)

	err = r.apply(ctx)
	r.st.Finished = time.Now()
	switch {
	case errors.Is(err, errUpToDate):
		r.st.State = StateUpToDate
		r.logf("Nada a fazer: esta já é a versão mais nova.")
		err = nil
	case err != nil:
		r.st.State, r.st.Error = StateFailed, err.Error()
		r.logf("FALHOU: %v", err)
		r.logf("Nada foi instalado além do que o log acima mostra; a versão em uso continua funcionando.")
	default:
		r.st.State = StateSuccess
		r.logf("Concluído: HeimdallDNS %s instalado e rodando.", r.st.To)
	}
	r.save()
	return err
}

var errUpToDate = errors.New("já está na versão mais nova")

func (r *Runner) apply(ctx context.Context) error {
	format, err := r.Detect(ctx)
	if err != nil {
		return err
	}
	r.st.Format = format
	r.logf("Instalado pelo pacote: %s (%s)", format, r.Arch)

	r.logf("Consultando a última versão publicada…")
	latest, err := r.latest(ctx)
	if err != nil {
		return fmt.Errorf("consulta da última versão: %w", err)
	}
	r.logf("Última versão publicada: %s", latest)
	if !updates.Newer(latest, r.Current) {
		return errUpToDate
	}
	r.st.To = latest
	r.save()

	asset, err := assetName(format, r.Arch, latest)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(r.Dir, "baixando-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	base := r.Downloads + "/v" + latest + "/"
	get := func(name string) ([]byte, error) {
		r.logf("Baixando %s…", name)
		return r.fetch(ctx, base+name, 1<<20)
	}
	sums, err := get("checksums.txt")
	if err != nil {
		return err
	}
	cert, err := get("checksums.txt.pem")
	if err != nil {
		return err
	}
	sig, err := get("checksums.txt.sig")
	if err != nil {
		return err
	}
	r.logf("Conferindo a assinatura (Sigstore: workflow de release de %s, tag v%s)…", Repo, latest)
	if err := r.Verify(sums, cert, sig, latest); err != nil {
		return fmt.Errorf("assinatura: %w", err)
	}
	r.logf("Assinatura válida.")
	want, err := ChecksumOf(sums, asset)
	if err != nil {
		return err
	}

	r.logf("Baixando %s…", asset)
	pkg := filepath.Join(tmp, asset)
	got, size, err := r.download(ctx, base+asset, pkg)
	if err != nil {
		return err
	}
	if got != want {
		return fmt.Errorf("SHA-256 de %s não confere (baixado %s, esperado %s)", asset, got, want)
	}
	r.logf("SHA-256 confere (%s, %.1f MB).", want[:16]+"…", float64(size)/1e6)

	r.logf("Instalando… o DNS fica fora por alguns segundos enquanto o serviço reinicia.")
	name, args := installCmd(format, pkg)
	r.logf("$ %s %s", name, strings.Join(args, " "))
	if err := r.Run(ctx, logWriter{r}, name, args...); err != nil {
		return fmt.Errorf("instalação: %w", err)
	}

	r.logf("Esperando o serviço voltar…")
	deadline := time.Now().Add(90 * time.Second)
	wait := func() error {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
			return nil
		}
	}
	for !r.ServiceActive(ctx) {
		if time.Now().After(deadline) {
			return errors.New("o pacote foi instalado, mas o serviço heimdalldns não voltou em 90 s (veja journalctl -u heimdalldns)")
		}
		if err := wait(); err != nil {
			return err
		}
	}
	// Ativo no systemd não basta: o DNS só começa a ouvir depois de carregar
	// as listas (alguns segundos com listas grandes).
	if r.DNSReady == nil || len(r.DNSAddrs) == 0 {
		return nil
	}
	r.logf("Serviço ativo; esperando o DNS responder em %s…", strings.Join(r.DNSAddrs, ", "))
	start := time.Now()
	for {
		for _, a := range r.DNSAddrs {
			if r.DNSReady(ctx, a) {
				r.logf("DNS respondendo em %s (%.1f s depois de o serviço subir).", a, time.Since(start).Seconds())
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("o pacote foi instalado e o serviço está ativo, mas o DNS não respondeu em %s (veja journalctl -u heimdalldns)", strings.Join(r.DNSAddrs, ", "))
		}
		if err := wait(); err != nil {
			return err
		}
	}
}

// takeRequest lê e apaga o pedido (sem seguir links: o arquivo está na pasta
// do serviço, que não é do root).
func (r *Runner) takeRequest() (string, bool) {
	f, err := os.OpenFile(r.RequestPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", false
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", false
	}
	b, _ := io.ReadAll(io.LimitReader(f, 512))
	_ = os.Remove(r.RequestPath)
	return sanitize(strings.SplitN(string(b), "\n", 2)[0]), true
}

type release struct {
	TagName    string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
}

func (r *Runner) latest(ctx context.Context) (string, error) {
	b, err := r.fetch(ctx, r.APIURL, 1<<20)
	if err != nil {
		return "", err
	}
	var rel release
	if err := json.Unmarshal(b, &rel); err != nil {
		return "", err
	}
	if rel.TagName == "" || rel.Draft || rel.Prerelease {
		return "", errors.New("a última versão publicada não é estável")
	}
	return strings.TrimPrefix(rel.TagName, "v"), nil
}

func (r *Runner) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "HeimdallDNS/"+strings.TrimPrefix(r.Current, "v"))
	resp, err := r.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return resp, nil
}

func (r *Runner) fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	resp, err := r.get(ctx, url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(io.LimitReader(resp.Body, limit))
}

func (r *Runner) download(ctx context.Context, url, dst string) (string, int64, error) {
	resp, err := r.get(ctx, url)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return "", 0, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, 200<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// assetName é o nome do pacote na release (o mesmo padrão do GoReleaser/nFPM).
func assetName(format, goarch, version string) (string, error) {
	archs := map[string]map[string]string{
		FormatDeb:  {"amd64": "amd64", "arm64": "arm64", "arm": "armhf"},
		FormatRPM:  {"amd64": "x86_64", "arm64": "aarch64", "arm": "armv7hl"},
		FormatArch: {"amd64": "x86_64", "arm64": "aarch64", "arm": "armv7h"},
	}
	a, ok := archs[format][goarch]
	if !ok {
		return "", fmt.Errorf("sem pacote %s para a arquitetura %s", format, goarch)
	}
	switch format {
	case FormatDeb:
		return fmt.Sprintf("heimdalldns_%s_%s.deb", version, a), nil
	case FormatRPM:
		return fmt.Sprintf("heimdalldns-%s-1.%s.rpm", version, a), nil
	default:
		return fmt.Sprintf("heimdalldns-%s-1-%s.pkg.tar.zst", version, a), nil
	}
}

func installCmd(format, pkg string) (string, []string) {
	switch format {
	case FormatDeb:
		return "apt-get", []string{"install", "-y", "-o", "Dpkg::Options::=--force-confold", "-o", "Dpkg::Options::=--force-confdef", pkg}
	case FormatRPM:
		if _, err := exec.LookPath("dnf"); err == nil {
			return "dnf", []string{"install", "-y", pkg}
		}
		return "rpm", []string{"-Uvh", pkg}
	default:
		return "pacman", []string{"-U", "--noconfirm", pkg}
	}
}

// detectFormat descobre por qual gerenciador o binário foi instalado.
func detectFormat(ctx context.Context) (string, error) {
	const bin = "/usr/bin/heimdalldns"
	try := func(name string, args ...string) bool {
		if _, err := exec.LookPath(name); err != nil {
			return false
		}
		return exec.CommandContext(ctx, name, args...).Run() == nil
	}
	switch {
	case try("dpkg-query", "-S", bin):
		return FormatDeb, nil
	case try("rpm", "-qf", bin):
		return FormatRPM, nil
	case try("pacman", "-Qo", bin):
		return FormatArch, nil
	}
	return "", errors.New("o HeimdallDNS não foi instalado por pacote (.deb, .rpm ou Arch); atualize manualmente")
}

func runCmd(ctx context.Context, out io.Writer, name string, args ...string) error {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=a", "LC_ALL=C.UTF-8")
	return cmd.Run()
}

func (r *Runner) logf(format string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	fmt.Fprintf(r.log, "[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, a...))
}

// logWriter manda a saída do gerenciador de pacotes para o log, linha a linha.
type logWriter struct{ r *Runner }

func (w logWriter) Write(b []byte) (int, error) {
	w.r.mu.Lock()
	defer w.r.mu.Unlock()
	return w.r.log.Write(b)
}

func (r *Runner) save() {
	b, _ := json.MarshalIndent(r.st, "", "  ")
	p := filepath.Join(r.Dir, statusFile)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err == nil {
		_ = os.Rename(tmp, p)
	}
}
