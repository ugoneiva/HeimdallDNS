// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package main

import (
	"context"
	"errors"
	"flag"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ugoneiva/HeimdallDNS/internal/selfupdate"
)

// runUpdateApply é o executor da atualização pelo painel. Roda como root, pela
// unidade heimdalldns-update.service (disparada por heimdalldns-update.path
// quando o painel grava o pedido); não é para uso manual.
func runUpdateApply(args []string) error {
	fs := flag.NewFlagSet("update-apply", flag.ExitOnError)
	dataDir := fs.String("data-dir", "/var/lib/heimdalldns", "diretório de dados do serviço (onde fica o pedido)")
	_ = fs.Parse(args)
	if os.Geteuid() != 0 {
		return errors.New("update-apply precisa rodar como root (pela unidade heimdalldns-update.service)")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	return selfupdate.NewRunner(version, *dataDir).Apply(ctx)
}
