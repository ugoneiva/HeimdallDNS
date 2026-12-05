// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"syscall"
)

// newLogHandler escreve o log em texto no stderr. Quando o stderr é o journal
// do systemd, cada linha leva o prefixo de prioridade do syslog ("<4>"), para
// que `journalctl -p warning` e as ferramentas de monitoração enxerguem os
// avisos e erros (sem o prefixo, tudo chega como "info").
func newLogHandler(w io.Writer, level slog.Leveler) slog.Handler {
	opts := &slog.HandlerOptions{Level: level}
	if !stderrIsJournal() {
		return slog.NewTextHandler(w, opts)
	}
	var j journalHandler
	for i, p := range journalPrio {
		j.h[i] = slog.NewTextHandler(prefixWriter{w, []byte(fmt.Sprintf("<%d>", p))}, opts)
	}
	return j
}

// Prioridades do syslog para debug, info, warn e error.
var journalPrio = [4]int{7, 6, 4, 3}

// stderrIsJournal confere JOURNAL_STREAM ("dispositivo:inode") com o stderr,
// como recomenda o systemd (a variável vaza para processos filhos).
func stderrIsJournal() bool {
	v := os.Getenv("JOURNAL_STREAM")
	if v == "" {
		return false
	}
	var dev, ino uint64
	if _, err := fmt.Sscanf(v, "%d:%d", &dev, &ino); err != nil {
		return false
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(int(os.Stderr.Fd()), &st); err != nil {
		return false
	}
	return uint64(st.Dev) == dev && uint64(st.Ino) == ino
}

type journalHandler struct{ h [4]slog.Handler }

func journalIndex(l slog.Level) int {
	switch {
	case l < slog.LevelInfo:
		return 0
	case l < slog.LevelWarn:
		return 1
	case l < slog.LevelError:
		return 2
	}
	return 3
}

func (j journalHandler) Enabled(ctx context.Context, l slog.Level) bool {
	return j.h[0].Enabled(ctx, l)
}

func (j journalHandler) Handle(ctx context.Context, r slog.Record) error {
	return j.h[journalIndex(r.Level)].Handle(ctx, r)
}

func (j journalHandler) WithAttrs(a []slog.Attr) slog.Handler {
	var out journalHandler
	for i, h := range j.h {
		out.h[i] = h.WithAttrs(a)
	}
	return out
}

func (j journalHandler) WithGroup(n string) slog.Handler {
	var out journalHandler
	for i, h := range j.h {
		out.h[i] = h.WithGroup(n)
	}
	return out
}

// prefixWriter põe o prefixo antes de cada registro (o TextHandler escreve
// um registro inteiro por chamada de Write).
type prefixWriter struct {
	w      io.Writer
	prefix []byte
}

func (p prefixWriter) Write(b []byte) (int, error) {
	buf := make([]byte, 0, len(p.prefix)+len(b))
	buf = append(append(buf, p.prefix...), b...)
	if _, err := p.w.Write(buf); err != nil {
		return 0, err
	}
	return len(b), nil
}
