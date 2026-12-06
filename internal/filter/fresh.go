// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package filter

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

// StaleAfter: uma lista cuja data (declarada pelo autor, do servidor ou da
// última mudança de conteúdo) passa disso é tratada como parada. Download que
// funciona não basta: uma fonte abandonada continua respondendo 200 com o
// conteúdo congelado.
const StaleAfter = 14 * 24 * time.Hour

// Meta acompanha a cópia baixada de uma lista (arquivo <cópia>.meta.json).
type Meta struct {
	SHA256       string    `json:"sha256"`
	Declared     time.Time `json:"declared,omitzero"`      // data no cabeçalho da lista
	LastModified time.Time `json:"last_modified,omitzero"` // cabeçalho HTTP Last-Modified
	ChangedAt    time.Time `json:"changed_at,omitzero"`    // quando o conteúdo mudou pela última vez
}

// Date é a melhor estimativa de quando a fonte foi atualizada: a data que a
// própria lista declara; senão a do servidor; senão a última vez em que o
// conteúdo baixado mudou.
func (m Meta) Date() time.Time {
	switch {
	case !m.Declared.IsZero():
		return m.Declared
	case !m.LastModified.IsZero():
		return m.LastModified
	}
	return m.ChangedAt
}

// Stale diz se a fonte está parada há mais de StaleAfter.
func (m Meta) Stale(now time.Time) bool {
	d := m.Date()
	return !d.IsZero() && now.Sub(d) > StaleAfter
}

func metaPath(cache string) string { return strings.TrimSuffix(cache, ".txt") + ".meta.json" }

// ReadMeta lê o registro da cópia (vazio se não houver).
func ReadMeta(cache string) Meta {
	var m Meta
	if b, err := os.ReadFile(metaPath(cache)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	return m
}

// UpdateMeta registra uma cópia recém-baixada em cache: a data declarada, o
// Last-Modified da resposta e, se o conteúdo mudou, a hora da mudança.
func UpdateMeta(cache string, resp *http.Response, now time.Time) (Meta, error) {
	f, err := os.Open(cache)
	if err != nil {
		return Meta{}, err
	}
	defer f.Close()
	h := sha256.New()
	declared := DeclaredDate(io.TeeReader(io.LimitReader(f, 16<<10), h))
	if _, err := io.Copy(h, f); err != nil {
		return Meta{}, err
	}
	old := ReadMeta(cache)
	m := Meta{SHA256: hex.EncodeToString(h.Sum(nil)), Declared: declared, ChangedAt: old.ChangedAt}
	if resp != nil {
		if t, err := http.ParseTime(resp.Header.Get("Last-Modified")); err == nil && sane(t, now) {
			m.LastModified = t.UTC()
		}
	}
	if m.SHA256 != old.SHA256 || m.ChangedAt.IsZero() {
		m.ChangedAt = now.UTC()
	}
	b, _ := json.Marshal(m)
	tmp := metaPath(cache) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return m, err
	}
	return m, os.Rename(tmp, metaPath(cache))
}

var (
	headerDate  = regexp.MustCompile(`(?i)^\s*[!#]\s*(last[ _-]?modified|last[ _-]?updated|updated|timeupdated|generated|date|version)\s*:\s*(.+?)\s*$`)
	dateLayouts = []string{
		time.RFC3339Nano, time.RFC3339, time.RFC1123, time.RFC1123Z,
		"2006-01-02T15:04:05Z0700",
		"2006-01-02 15:04:05 MST", // Block List Project
		"2006-01-02 15:04:05",
		"02 Jan 2006 15:04 MST", // HaGeZi
		"02 Jan 2006 15:04:05 MST",
		"02 January 2006 15:04:05 MST", // StevenBlack, sem os parênteses
		"January 2, 2006 15:04:05 MST",
		"2006-01-02",
		"200601021504", // OISD: Version: 202612060006
		"20060102150405",
		"20060102",
	}
)

// DeclaredDate procura a data de atualização no cabeçalho da lista (linhas de
// comentário com ! ou # no início do arquivo). Zero se não achar.
func DeclaredDate(r io.Reader) time.Time {
	now := time.Now()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 64<<10)
	var best time.Time
	for i := 0; i < 80 && sc.Scan(); i++ {
		line := sc.Text()
		mt := headerDate.FindStringSubmatch(line)
		if mt == nil {
			continue
		}
		key := strings.ToLower(mt[1])
		v := strings.NewReplacer("(", "", ")", "").Replace(mt[2])
		for _, l := range dateLayouts {
			// "Version" só vale se for uma data (OISD); senão é número de versão.
			if key == "version" && !strings.HasPrefix(l, "2006010") {
				continue
			}
			t, err := time.Parse(l, v)
			if err == nil && sane(t, now) {
				if t.After(best) {
					best = t.UTC()
				}
				break
			}
		}
	}
	return best
}

func sane(t, now time.Time) bool {
	return t.Year() >= 2000 && t.Before(now.Add(48*time.Hour))
}
