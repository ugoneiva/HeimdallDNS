// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestJournalPriorityPrefix(t *testing.T) {
	var buf bytes.Buffer
	var j journalHandler
	for i, p := range journalPrio {
		j.h[i] = slog.NewTextHandler(prefixWriter{&buf, []byte{'<', byte('0' + p), '>'}}, &slog.HandlerOptions{Level: slog.LevelInfo})
	}
	log := slog.New(j).With("componente", "teste")
	log.Debug("some")
	log.Info("info")
	log.Warn("aviso")
	log.Error("erro")
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	want := []string{"<6>", "<4>", "<3>"}
	if len(lines) != len(want) {
		t.Fatalf("linhas = %q (debug não deveria sair com nível info)", lines)
	}
	for i, l := range lines {
		if !strings.HasPrefix(l, want[i]) || !strings.Contains(l, "componente=teste") {
			t.Errorf("linha %d = %q", i, l)
		}
	}
}

func TestStderrIsJournalWithoutEnv(t *testing.T) {
	t.Setenv("JOURNAL_STREAM", "")
	if stderrIsJournal() {
		t.Error("sem JOURNAL_STREAM não é journal")
	}
	t.Setenv("JOURNAL_STREAM", "1:2")
	if stderrIsJournal() {
		t.Error("JOURNAL_STREAM de outro arquivo não vale")
	}
}
