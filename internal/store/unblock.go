// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 JLW Security

package store

import (
	"database/sql"
	"errors"
	"time"
)

// Estados de um pedido de liberação.
const (
	UnblockPending  = "pending"
	UnblockApproved = "approved"
	UnblockDenied   = "denied"
)

// UnblockRequest é um pedido de liberação feito pela página de bloqueio.
type UnblockRequest struct {
	ID         int64     `json:"id"`
	Created    time.Time `json:"created"`
	ClientID   string    `json:"client_id"`
	ClientIP   string    `json:"client_ip"`
	ClientName string    `json:"client_name"`
	Domain     string    `json:"domain"`
	Reason     string    `json:"reason"`
	Note       string    `json:"note"`
	Status     string    `json:"status"`
	Scope      string    `json:"scope,omitempty"`
	Decided    time.Time `json:"decided,omitzero"`
	DecidedBy  string    `json:"decided_by,omitempty"`
}

// ErrNotPending: o pedido não existe ou já foi decidido.
var ErrNotPending = errors.New("pedido não encontrado ou já decidido")

const unblockCols = `id, created, client_id, client_ip, client_name, domain, reason, note, status, scope, decided, decided_by`

func scanUnblock(row interface{ Scan(...any) error }) (UnblockRequest, error) {
	var (
		u                UnblockRequest
		created, decided int64
	)
	err := row.Scan(&u.ID, &created, &u.ClientID, &u.ClientIP, &u.ClientName, &u.Domain, &u.Reason, &u.Note,
		&u.Status, &u.Scope, &decided, &u.DecidedBy)
	u.Created = time.Unix(created, 0)
	if decided > 0 {
		u.Decided = time.Unix(decided, 0)
	}
	return u, err
}

// AddUnblockRequest grava o pedido. Se já há um pendente do mesmo aparelho
// (IP) para o mesmo domínio, devolve esse (created = false).
func (s *Store) AddUnblockRequest(u UnblockRequest) (UnblockRequest, bool, error) {
	if old, err := scanUnblock(s.db.QueryRow(`SELECT `+unblockCols+` FROM unblock_requests
		WHERE client_ip = ? AND domain = ? AND status = 'pending'`, u.ClientIP, u.Domain)); err == nil {
		return old, false, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return UnblockRequest{}, false, err
	}
	if u.Created.IsZero() {
		u.Created = time.Now()
	}
	u.Status = UnblockPending
	res, err := s.db.Exec(`INSERT INTO unblock_requests (created, client_id, client_ip, client_name, domain, reason, note)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, u.Created.Unix(), u.ClientID, u.ClientIP, u.ClientName, u.Domain, u.Reason, u.Note)
	if err != nil {
		return UnblockRequest{}, false, err
	}
	u.ID, _ = res.LastInsertId()
	return u, true, nil
}

// CountUnblockRequests conta os pedidos de um IP desde since (limite de abuso).
func (s *Store) CountUnblockRequests(ip string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT count(*) FROM unblock_requests WHERE client_ip = ? AND created >= ?`, ip, since.Unix()).Scan(&n)
	return n, err
}

// UnblockRequests lista os pedidos, mais novos primeiro. status "" = todos;
// ip "" = de todos os aparelhos.
func (s *Store) UnblockRequests(status, ip string, limit int) ([]UnblockRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	q := `SELECT ` + unblockCols + ` FROM unblock_requests WHERE (? = '' OR status = ?) AND (? = '' OR client_ip = ?)
		ORDER BY id DESC LIMIT ?`
	rows, err := s.db.Query(q, status, status, ip, ip, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []UnblockRequest{}
	for rows.Next() {
		u, err := scanUnblock(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// UnblockRequest lê um pedido.
func (s *Store) UnblockRequest(id int64) (UnblockRequest, error) {
	u, err := scanUnblock(s.db.QueryRow(`SELECT `+unblockCols+` FROM unblock_requests WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return u, ErrNotPending
	}
	return u, err
}

// DecideUnblockRequest marca o pedido pendente como aprovado ou recusado.
func (s *Store) DecideUnblockRequest(id int64, status, scope, by string, at time.Time) error {
	res, err := s.db.Exec(`UPDATE unblock_requests SET status = ?, scope = ?, decided = ?, decided_by = ?
		WHERE id = ? AND status = 'pending'`, status, scope, at.Unix(), by, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotPending
	}
	return nil
}

// PurgeUnblockRequests apaga os pedidos decididos antes de before.
func (s *Store) PurgeUnblockRequests(before time.Time) (int64, error) {
	res, err := s.db.Exec(`DELETE FROM unblock_requests WHERE status != 'pending' AND decided < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
