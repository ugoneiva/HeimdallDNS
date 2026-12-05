// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package updates

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewer(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"0.2.0", "0.1.1", true},
		{"v0.1.10", "0.1.9", true},
		{"0.1.1", "0.1.1", false},
		{"0.1.0", "0.1.1", false},
		{"1.0.0", "0.99.99", true},
		{"0.2.0", "0.2.0-rc1", true},
		{"0.2.0-rc1", "0.2.0", false},
		{"0.1.1", "v0.1.1-dirty", false},
		{"0.1.1", "v0.1.1-5-g9f9c074", false},
		{"0.1.2", "v0.1.1-5-g9f9c074-dirty", true},
		{"0.2.0", "dev", false},
		{"lixo", "0.1.0", false},
		{"0.2", "0.1.0", false},
	} {
		if got := Newer(c.a, c.b); got != c.want {
			t.Errorf("Newer(%q, %q) = %v", c.a, c.b, got)
		}
	}
}

func TestCheck(t *testing.T) {
	var ua string
	tag := "v0.2.0"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ua = r.Header.Get("User-Agent")
		w.Write([]byte(`{"tag_name":"` + tag + `","html_url":"https://exemplo/rel","published_at":"2026-12-05T12:00:00Z"}`))
	}))
	defer srv.Close()
	notified := ""
	var news []Info
	c := New(Options{
		URL: srv.URL, Current: "0.1.1",
		OnNew:        func(i Info) { news = append(news, i) },
		Notified:     func() string { return notified },
		MarkNotified: func(v string) { notified = v },
	})
	info := c.Check(t.Context())
	if !info.Available || info.Latest != "0.2.0" || info.URL != "https://exemplo/rel" || info.Published.IsZero() {
		t.Fatalf("info = %+v", info)
	}
	if !strings.HasPrefix(ua, "HeimdallDNS/0.1.1") {
		t.Errorf("User-Agent = %q", ua)
	}
	c.Check(t.Context())
	if len(news) != 1 || notified != "0.2.0" {
		t.Errorf("aviso deveria sair uma vez por versão: %d (%q)", len(news), notified)
	}
	tag = "v0.1.1"
	if info := c.Check(t.Context()); info.Available {
		t.Errorf("mesma versão não é novidade: %+v", info)
	}
}

func TestCheckError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "limite", http.StatusForbidden)
	}))
	defer srv.Close()
	c := New(Options{URL: srv.URL, Current: "0.1.1"})
	if info := c.Check(t.Context()); info.Error == "" || info.Available || info.CheckedAt.IsZero() {
		t.Errorf("info = %+v", info)
	}
}
