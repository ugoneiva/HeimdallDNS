// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package selfupdate

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Caminhos fixos da atualização pelo painel.
const (
	// StatusDir é do root (0755): o executor grava o log e o estado aqui e o
	// serviço (sem root) só lê. Fica fora da pasta de dados do serviço para
	// que ele não consiga trocar os arquivos por links.
	StatusDir = "/var/lib/heimdalldns-update"
	// PathUnit é a unidade do systemd que vigia o pedido e chama o executor.
	PathUnit = "/usr/lib/systemd/system/heimdalldns-update.path"
	// RequestName é o arquivo de pedido, na pasta de dados do serviço.
	RequestName = "update-request"

	statusFile = "status.json"
	logFile    = "update.log"
)

// Estados da atualização.
const (
	StateIdle     = "idle"
	StateRunning  = "running"
	StateSuccess  = "success"
	StateUpToDate = "uptodate"
	StateFailed   = "failed"
)

// Status é o estado gravado pelo executor.
type Status struct {
	State       string    `json:"state"`
	From        string    `json:"from,omitempty"`
	To          string    `json:"to,omitempty"`
	Format      string    `json:"format,omitempty"` // deb, rpm ou archlinux
	RequestedBy string    `json:"requested_by,omitempty"`
	Started     time.Time `json:"started,omitzero"`
	Finished    time.Time `json:"finished,omitzero"`
	Error       string    `json:"error,omitempty"`
}

// Supported diz se esta instalação atualiza pelo painel (pacote .deb, .rpm ou
// Arch com a unidade heimdalldns-update.path) e, se não, por quê.
func Supported() (bool, string) {
	if _, err := os.Stat(PathUnit); err != nil {
		return false, "instalação sem a unidade heimdalldns-update.path (Docker, tar.gz ou pacote anterior à 0.2.1): atualize pelo gerenciador de pacotes ou pela imagem"
	}
	if fi, err := os.Stat(StatusDir); err != nil || !fi.IsDir() {
		return false, "pasta " + StatusDir + " não existe (reinstale o pacote)"
	}
	return true, ""
}

// ReadStatus lê o estado gravado pelo executor (idle se nunca rodou).
func ReadStatus(dir string) Status {
	b, err := os.ReadFile(filepath.Join(dir, statusFile))
	if err != nil {
		return Status{State: StateIdle}
	}
	var s Status
	if json.Unmarshal(b, &s) != nil || s.State == "" {
		return Status{State: StateIdle}
	}
	return s
}

// ReadLog devolve o log a partir de offset (bytes) e o novo offset. Se o log
// recomeçou (ficou menor que offset), lê do início.
func ReadLog(dir string, offset int64) (string, int64, error) {
	f, err := os.Open(filepath.Join(dir, logFile))
	if errors.Is(err, fs.ErrNotExist) {
		return "", 0, nil
	}
	if err != nil {
		return "", offset, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", offset, err
	}
	if offset < 0 || offset > fi.Size() {
		offset = 0
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return "", offset, err
	}
	b, err := io.ReadAll(io.LimitReader(f, 256<<10))
	if err != nil {
		return "", offset, err
	}
	return string(b), offset + int64(len(b)), nil
}

// WriteRequest registra o pedido na pasta de dados do serviço; o systemd
// percebe a mudança e chama o executor. O conteúdo é só informativo (quem
// pediu): o executor decide sozinho o que instalar.
func WriteRequest(dataDir, who string) error {
	p := filepath.Join(dataDir, RequestName)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(sanitize(who)+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// sanitize deixa só caracteres imprimíveis e corta o tamanho (o texto vem do
// lado sem privilégio e vai para o log do root).
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len([]rune(s)) > 64 {
		s = string([]rune(s)[:64])
	}
	return strings.TrimSpace(s)
}
