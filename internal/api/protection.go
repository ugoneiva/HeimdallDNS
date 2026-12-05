// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/ugoneiva/HeimdallDNS/internal/server"
	"github.com/ugoneiva/HeimdallDNS/internal/store"
)

// ProtectionKey guarda as proteções editadas no painel (sobrepõem o arquivo).
const ProtectionKey = "dns.protection"

// LoadProtection devolve as proteções do painel ou, se nunca salvas, as do
// arquivo de configuração.
func LoadProtection(st *store.Store, def server.Protection) (server.Protection, error) {
	var p server.Protection
	ok, err := st.GetJSON(ProtectionKey, &p)
	if err != nil || !ok {
		return def, err
	}
	return p, nil
}

func (a *api) protectionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/dns/protection", a.getProtection)
	mux.HandleFunc("PUT /api/dns/protection", a.putProtection)
	mux.HandleFunc("DELETE /api/dns/protection", a.resetProtection)
}

func (a *api) getProtection(w http.ResponseWriter, _ *http.Request) {
	var saved server.Protection
	custom, err := a.Store.GetJSON(ProtectionKey, &saved)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	p := a.Server.Protection()
	if p.RebindAllow == nil {
		p.RebindAllow = []string{}
	}
	def := a.ProtectionConfig
	if def.RebindAllow == nil {
		def.RebindAllow = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": p, "config": def, "custom": custom,
		// Com um upstream na rede interna a proteção contra rebinding fica
		// suspensa (as respostas internas são legítimas).
		"rebind_active": a.Server.RebindActive(),
	})
}

func (a *api) putProtection(w http.ResponseWriter, r *http.Request) {
	var body server.Protection
	if !readJSON(w, r, &body) {
		return
	}
	body = body.Normalize()
	for _, d := range body.RebindAllow {
		if strings.ContainsAny(d, " /@:") || !strings.Contains(d, ".") && d != "local" {
			writeErr(w, http.StatusBadRequest, errors.New("exceção inválida: "+d+" (use um domínio, ex.: plex.direct)"))
			return
		}
	}
	if err := a.Store.SetJSON(ProtectionKey, body); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.Server.SetProtection(body)
	a.audit(r, "dns.protection.update", "", map[string]any{
		"cname_check": body.CNAMECheck, "rebind": body.Rebind, "rebind_allow": body.RebindAllow,
		"firefox_canary": body.FirefoxCanary, "block_icloud_relay": body.BlockICloudRelay,
	}, nil)
	a.getProtection(w, r)
}

// resetProtection volta às proteções do arquivo de configuração.
func (a *api) resetProtection(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.DeleteSetting(ProtectionKey); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.Server.SetProtection(a.ProtectionConfig)
	a.audit(r, "dns.protection.reset", "", nil, nil)
	a.getProtection(w, r)
}
