// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package filter

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Cabeçalhos reais das listas (baixados em 06/12/2026).
func TestDeclaredDateRealHeaders(t *testing.T) {
	for file, want := range map[string]string{
		"head-hagezi-pro.txt":     "2026-12-05T23:03:00Z",
		"head-stevenblack.txt":    "2026-12-03T02:07:27Z",
		"head-oisd-big.txt":       "2026-12-06T00:06:35Z",
		"head-phishing-army.txt":  "2026-12-05T23:03:31Z",
		"head-adguard-dns.txt":    "2026-12-05T22:08:46.106Z",
		"head-urlhaus-filter.txt": "2026-12-05T12:09:02Z",
		"head-blp-torrent.txt":    "2026-07-06T00:40:32Z",
	} {
		f, err := os.Open(filepath.Join("testdata", file))
		if err != nil {
			t.Fatal(err)
		}
		got := DeclaredDate(f)
		f.Close()
		w, _ := time.Parse(time.RFC3339Nano, want)
		if !got.Equal(w) {
			t.Errorf("%s: %v, esperado %v", file, got, w)
		}
	}
	if d := DeclaredDate(strings.NewReader("! Version: 1.2.3\nexemplo.com\n")); !d.IsZero() {
		t.Errorf("número de versão não é data: %v", d)
	}
	if d := DeclaredDate(strings.NewReader("# Last modified: 2099-01-01\n")); !d.IsZero() {
		t.Errorf("data no futuro deveria ser ignorada: %v", d)
	}
}

func TestMetaDateAndStale(t *testing.T) {
	now := time.Now()
	old := now.Add(-30 * 24 * time.Hour)
	if !(Meta{Declared: old, LastModified: now, ChangedAt: now}).Stale(now) {
		t.Error("a data declarada pelo autor vale mais que a do servidor")
	}
	if (Meta{LastModified: now.Add(-time.Hour), ChangedAt: old}).Stale(now) {
		t.Error("sem data declarada, vale o Last-Modified")
	}
	if !(Meta{ChangedAt: old}).Stale(now) {
		t.Error("sem datas, vale a última mudança de conteúdo")
	}
	if (Meta{}).Stale(now) {
		t.Error("sem informação nenhuma não é parada")
	}
}

// Uma lista que baixa com 200, mas com data declarada antiga, aparece como
// parada e avisa uma vez só.
func TestManagerStaleList(t *testing.T) {
	declared := time.Now().Add(-40 * 24 * time.Hour).UTC().Format(time.RFC3339)
	body := fmt.Sprintf("! Last modified: %s\n||parada.example^\n", declared)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, body) }))
	defer srv.Close()
	var notified atomic.Int32
	m := NewManager(ManagerOptions{CacheDir: t.TempDir(), OnStale: func(name, url string, since time.Time) { notified.Add(1) }})
	m.SetUser([]ListSpec{{ID: 1, Name: "Velha", URL: srv.URL + "/l.txt", Enabled: true}}, nil, nil)
	m.Refresh(context.Background())
	m.Refresh(context.Background())
	st := m.Status()[0]
	if !st.Stale || st.SourceDate.Format(time.RFC3339) != declared || st.Error != "" || st.Rules != 1 {
		t.Fatalf("status = %+v", st)
	}
	time.Sleep(50 * time.Millisecond)
	if n := notified.Load(); n != 1 {
		t.Errorf("avisos = %d, esperado 1", n)
	}

	// Lista atual: não é parada.
	body = fmt.Sprintf("! Last modified: %s\n||nova.example^\n", time.Now().UTC().Format(time.RFC3339))
	m.Refresh(context.Background())
	if st := m.Status()[0]; st.Stale {
		t.Errorf("lista atualizada continua parada: %+v", st)
	}
}

// Sem data no arquivo nem Last-Modified: a mudança de conteúdo é registrada.
func TestUpdateMetaTracksContentChange(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "x.txt")
	os.WriteFile(p, []byte("a.example\n"), 0o644)
	t0 := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	m1, err := UpdateMeta(p, nil, t0)
	if err != nil || !m1.ChangedAt.Equal(t0) {
		t.Fatalf("primeira = %+v %v", m1, err)
	}
	m2, _ := UpdateMeta(p, nil, t0.Add(48*time.Hour))
	if !m2.ChangedAt.Equal(t0) {
		t.Errorf("conteúdo igual não deveria mudar a data: %v", m2.ChangedAt)
	}
	os.WriteFile(p, []byte("b.example\n"), 0o644)
	m3, _ := UpdateMeta(p, nil, t0.Add(72*time.Hour))
	if !m3.ChangedAt.Equal(t0.Add(72 * time.Hour)) {
		t.Errorf("conteúdo novo deveria mudar a data: %v", m3.ChangedAt)
	}
	if got := ReadMeta(p); got.SHA256 != m3.SHA256 {
		t.Errorf("ReadMeta = %+v", got)
	}
}
