/*
Chronokeep Accounts - Shared Account API
Copyright (C) 2026 James Sentinella

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package sqlite

import (
	"chronokeep/accounts/database"
	"chronokeep/accounts/types"
	"context"
	"fmt"
	"time"
)

// AddSession Adds a new login session.
func (s *SQLite) AddSession(session types.Session) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"INSERT INTO session(session_id, account_id, session_refresh_hash, session_expires_at) VALUES (?, ?, ?, ?);",
		session.Identifier,
		session.AccountIdentifier,
		session.RefreshHash,
		session.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("unable to add session: %v", err)
	}
	return nil
}

func (s *SQLite) getSessionInternal(query string, value string) (*types.Session, error) {
	db, err := s.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.QueryContext(
		ctx,
		query,
		value,
		time.Now().Unix(),
	)
	if err != nil {
		return nil, fmt.Errorf("error retrieving session: %v", err)
	}
	defer res.Close()
	if !res.Next() {
		return nil, nil
	}
	var session types.Session
	err = res.Scan(
		&session.Identifier,
		&session.AccountIdentifier,
		&session.RefreshHash,
		&session.ExpiresAt,
	)
	if err != nil {
		return nil, fmt.Errorf("error getting session information: %v", err)
	}
	return &session, nil
}

// GetSession Gets a session that hasn't expired by its id.
func (s *SQLite) GetSession(id string) (*types.Session, error) {
	return s.getSessionInternal(
		"SELECT session_id, account_id, session_refresh_hash, session_expires_at FROM session WHERE session_id=? AND session_expires_at>?;",
		id,
	)
}

// GetSessionByRefresh Gets a session that hasn't expired by the hash of its refresh token.
func (s *SQLite) GetSessionByRefresh(refreshHash string) (*types.Session, error) {
	return s.getSessionInternal(
		"SELECT session_id, account_id, session_refresh_hash, session_expires_at FROM session WHERE session_refresh_hash=? AND session_expires_at>?;",
		refreshHash,
	)
}

// UpdateSession Stores a session's new refresh token and expiration, if the session still has the
// refresh token it was read with. Otherwise it returns database.ErrSessionChanged, so two
// refreshes with the same token can't both get new tokens, and a session that logged out at the
// same time stays logged out.
func (s *SQLite) UpdateSession(session types.Session, oldRefreshHash string) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.ExecContext(
		ctx,
		"UPDATE session SET session_refresh_hash=?, session_expires_at=? WHERE session_id=? AND session_refresh_hash=?;",
		session.RefreshHash,
		session.ExpiresAt,
		session.Identifier,
		oldRefreshHash,
	)
	if err != nil {
		return fmt.Errorf("error updating session: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on update session: %v", err)
	}
	if rows != 1 {
		return database.ErrSessionChanged
	}
	return nil
}

// DeleteSession Deletes a single session, logging that device out.
func (s *SQLite) DeleteSession(id string) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"DELETE FROM session WHERE session_id=?;",
		id,
	)
	if err != nil {
		return fmt.Errorf("error deleting session: %v", err)
	}
	return nil
}

// DeleteAccountSessions Deletes every session for an account except the one given in keep, which
// can be empty to log the account out everywhere.
func (s *SQLite) DeleteAccountSessions(account int64, keep string) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"DELETE FROM session WHERE account_id=? AND session_id<>?;",
		account,
		keep,
	)
	if err != nil {
		return fmt.Errorf("error deleting account sessions: %v", err)
	}
	return nil
}

// DeleteExpiredSessions Clears out sessions whose refresh tokens have run out.
func (s *SQLite) DeleteExpiredSessions() error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"DELETE FROM session WHERE session_expires_at<=?;",
		time.Now().Unix(),
	)
	if err != nil {
		return fmt.Errorf("error deleting expired sessions: %v", err)
	}
	return nil
}
