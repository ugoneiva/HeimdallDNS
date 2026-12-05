// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package api

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ugoneiva/HeimdallDNS/internal/selfupdate"
)

func (a *api) updateRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/update", a.getUpdate)
	mux.HandleFunc("POST /api/update/check", a.checkUpdate)
	mux.HandleFunc("POST /api/update/start", a.startUpdate)
}

func (a *api) updateDir() string {
	if a.UpdateDir != "" {
		return a.UpdateDir
	}
	return selfupdate.StatusDir
}

func (a *api) updateSupported() (bool, string) {
	if a.UpdateSupported != nil {
		return a.UpdateSupported()
	}
	if a.DataDir == "" {
		return false, "sem pasta de dados"
	}
	return selfupdate.Supported()
}

// pendingRequest diz desde quando há um pedido ainda não pego pelo executor.
func (a *api) pendingRequest() *time.Time {
	if a.DataDir == "" {
		return nil
	}
	fi, err := os.Stat(filepath.Join(a.DataDir, selfupdate.RequestName))
	if err != nil {
		return nil
	}
	t := fi.ModTime()
	return &t
}

// getUpdate devolve a versão disponível, se dá para atualizar por aqui, o
// estado da última atualização e o log a partir de ?offset= (bytes).
func (a *api) getUpdate(w http.ResponseWriter, r *http.Request) {
	ok, reason := a.updateSupported()
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	text, next, err := selfupdate.ReadLog(a.updateDir(), offset)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	info := a.Updates.Info()
	if info.Current == "" {
		info.Current = a.Version
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"supported": ok, "reason": reason, "info": info,
		"job": selfupdate.ReadStatus(a.updateDir()), "pending_since": a.pendingRequest(),
		// reset: o log recomeçou (outra atualização); o painel limpa o terminal.
		"log": text, "offset": next, "reset": next < offset,
	})
}

// checkUpdate consulta a última versão agora (botão "Verificar agora").
func (a *api) checkUpdate(w http.ResponseWriter, r *http.Request) {
	if a.Updates == nil {
		writeErr(w, http.StatusConflict, errors.New("a consulta de versão nova está desligada (updates.check)"))
		return
	}
	writeJSON(w, http.StatusOK, a.Updates.Check(r.Context()))
}

// startUpdate registra o pedido; o systemd chama o executor (root), que decide
// sozinho o que instalar e confere a assinatura.
func (a *api) startUpdate(w http.ResponseWriter, r *http.Request) {
	if ok, reason := a.updateSupported(); !ok {
		writeErr(w, http.StatusConflict, errors.New(reason))
		return
	}
	if st := selfupdate.ReadStatus(a.updateDir()); st.State == selfupdate.StateRunning {
		writeErr(w, http.StatusConflict, errors.New("já há uma atualização em andamento"))
		return
	}
	// Pedido recente ainda não pego: espera. Um pedido antigo (o executor não
	// respondeu, unidade desligada) é substituído.
	if p := a.pendingRequest(); p != nil && time.Since(*p) < 2*time.Minute {
		writeErr(w, http.StatusConflict, errors.New("já há um pedido de atualização aguardando"))
		return
	}
	info := a.Updates.Info()
	if a.Updates != nil && !info.Available && info.CheckedAt.IsZero() {
		info = a.Updates.Check(r.Context())
	}
	if a.Updates != nil && !info.Available {
		writeErr(w, http.StatusConflict, errors.New("não há versão mais nova publicada"))
		return
	}
	who := "admin"
	if p := a.who(r); p != nil {
		who = p.Actor()
	}
	if err := selfupdate.WriteRequest(a.DataDir, who); err != nil {
		writeErr(w, http.StatusInternalServerError, err)
		return
	}
	a.audit(r, "update.start", info.Latest, map[string]any{"from": a.Version, "to": info.Latest}, nil)
	writeJSON(w, http.StatusAccepted, map[string]any{"requested": true, "to": info.Latest})
}
