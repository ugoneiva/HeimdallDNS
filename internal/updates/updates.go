// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

// Package updates avisa quando sai uma versão nova do HeimdallDNS: consulta a
// última versão publicada (por padrão, a API de releases do GitHub do
// projeto). Só a versão em uso vai no User-Agent; nada da rede é enviado.
package updates

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultURL é a última versão publicada do projeto.
const DefaultURL = "https://api.github.com/repos/ugoneiva/HeimdallDNS/releases/latest"

// Info é o resultado da última consulta.
type Info struct {
	Enabled   bool      `json:"enabled"`
	Current   string    `json:"current"`
	Latest    string    `json:"latest,omitempty"`
	Available bool      `json:"available"` // existe versão mais nova que a em uso
	URL       string    `json:"url,omitempty"`
	Published time.Time `json:"published,omitzero"`
	CheckedAt time.Time `json:"checked_at,omitzero"`
	Error     string    `json:"error,omitempty"`
}

type Options struct {
	URL      string
	Current  string        // versão em uso ("0.1.1" ou "v0.1.1"; "dev" nunca avisa)
	Interval time.Duration // padrão 12 h
	Client   *http.Client
	Logger   *slog.Logger
	// OnNew é chamado uma vez por versão nova encontrada (Notified/MarkNotified
	// evitam repetir o aviso depois de reiniciar).
	OnNew        func(Info)
	Notified     func() string
	MarkNotified func(version string)
}

type Checker struct {
	opts Options
	mu   sync.Mutex
	info Info
}

func New(opts Options) *Checker {
	if opts.URL == "" {
		opts.URL = DefaultURL
	}
	if opts.Interval <= 0 {
		opts.Interval = 12 * time.Hour
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: 20 * time.Second}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Checker{opts: opts, info: Info{Enabled: true, Current: opts.Current}}
}

// Info devolve o resultado da última consulta.
func (c *Checker) Info() Info {
	if c == nil {
		return Info{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.info
}

// Run consulta um pouco depois da partida e depois a cada intervalo (com uma
// variação aleatória, para as instalações não baterem todas juntas).
func (c *Checker) Run(ctx context.Context) {
	wait := time.Minute
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		c.Check(ctx)
		wait = c.opts.Interval + time.Duration(rand.Int64N(int64(c.opts.Interval/10)+1))
	}
}

type release struct {
	TagName     string    `json:"tag_name"`
	HTMLURL     string    `json:"html_url"`
	PublishedAt time.Time `json:"published_at"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
}

// Check consulta agora e devolve o resultado.
func (c *Checker) Check(ctx context.Context) Info {
	rel, err := c.fetch(ctx)
	c.mu.Lock()
	info := c.info
	info.CheckedAt = time.Now()
	if err != nil {
		info.Error = err.Error()
		c.info = info
		c.mu.Unlock()
		c.opts.Logger.Debug("consulta de versão nova falhou", "erro", err)
		return info
	}
	info.Error = ""
	info.Latest = strings.TrimPrefix(rel.TagName, "v")
	info.URL, info.Published = rel.HTMLURL, rel.PublishedAt
	info.Available = !rel.Draft && !rel.Prerelease && Newer(info.Latest, c.opts.Current)
	c.info = info
	c.mu.Unlock()

	if info.Available && (c.opts.Notified == nil || c.opts.Notified() != info.Latest) {
		c.opts.Logger.Info("versão nova do HeimdallDNS disponível", "em_uso", c.opts.Current, "nova", info.Latest, "notas", info.URL)
		if c.opts.OnNew != nil {
			c.opts.OnNew(info)
		}
		if c.opts.MarkNotified != nil {
			c.opts.MarkNotified(info.Latest)
		}
	}
	return info
}

func (c *Checker) fetch(ctx context.Context) (release, error) {
	var rel release
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.opts.URL, nil)
	if err != nil {
		return rel, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "HeimdallDNS/"+strings.TrimPrefix(c.opts.Current, "v"))
	resp, err := c.opts.Client.Do(req)
	if err != nil {
		return rel, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return rel, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&rel); err != nil {
		return rel, err
	}
	if rel.TagName == "" {
		return rel, errors.New("resposta sem versão")
	}
	return rel, nil
}

// Newer diz se a versão a é maior que b (semver X.Y.Z, com ou sem "v";
// -rc1/-beta contam como anteriores à versão final; -dirty e -5-gabc123, do
// git describe, como posteriores à tag). Versões que não
// são semver ("dev") nunca são comparadas.
func Newer(a, b string) bool {
	va, pa, ok1 := parse(a)
	vb, pb, ok2 := parse(b)
	if !ok1 || !ok2 {
		return false
	}
	for i := range 3 {
		if va[i] != vb[i] {
			return va[i] > vb[i]
		}
	}
	// Mesma X.Y.Z: a final vence a pré-versão (rc, beta, alpha). Sufixos do
	// git describe ("5-gabc123", "dirty") são compilações depois da tag.
	return pa == "" && isPrerelease(pb)
}

func isPrerelease(pre string) bool {
	pre = strings.ToLower(pre)
	for _, p := range []string{"rc", "beta", "alpha", "pre"} {
		if strings.HasPrefix(pre, p) {
			return true
		}
	}
	return false
}

func parse(v string) ([3]int, string, bool) {
	var out [3]int
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	v, pre, _ := strings.Cut(v, "-")
	v, _, _ = strings.Cut(v, "+")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, "", false
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, "", false
		}
		out[i] = n
	}
	return out, pre, true
}
