// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package main

import (
	"errors"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/ugoneiva/HeimdallDNS/internal/api"
	"github.com/ugoneiva/HeimdallDNS/internal/certs"
	"github.com/ugoneiva/HeimdallDNS/internal/config"
	"github.com/ugoneiva/HeimdallDNS/internal/server"
	"github.com/ugoneiva/HeimdallDNS/internal/store"
)

// startBlockPage abre a página "Por que fui bloqueado?" (HTTP, porta 80).
// Porta ocupada não impede o serviço de subir: a página fica fora e o painel
// mostra o motivo. Devolve nil, nil com block_page.listen vazio.
func startBlockPage(cfg *config.Config, db *store.Store, srv *server.Server, cm *certs.Manager, log *slog.Logger) (*api.BlockPage, *http.Server) {
	if cfg.BlockPage.Listen == "" {
		return nil, nil
	}
	bp := api.NewBlockPage(srv, api.BlockPageSettings{Enabled: cfg.BlockPage.Enabled, RedirectHTTP: cfg.BlockPage.RedirectHTTP})
	if err := api.LoadBlockPage(db, bp); err != nil {
		log.Warn("opções da página no painel ilegíveis; usando as do arquivo", "erro", err)
	}
	ln, err := net.Listen("tcp", cfg.BlockPage.Listen)
	if err != nil {
		bp.SetListenError(err)
		log.Warn("página de bloqueio fora do ar: porta indisponível", "endereco", cfg.BlockPage.Listen, "erro", err)
		return bp, nil
	}
	hs := &http.Server{
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second,
		IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
		ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelDebug), // varreduras e TLS na porta 80 não poluem o log
	}
	cm.SetHTTP01(bp)
	go func() {
		if err := bp.Serve(hs, ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("página de bloqueio parou", "erro", err)
		}
	}()
	log.Info("página de bloqueio ouvindo", "endereco", "http://"+ln.Addr().String(), "redirecionamento_http", bp.Settings().RedirectHTTP)
	return bp, hs
}
