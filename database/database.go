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

package database

import (
	"errors"
	"time"

	"chronokeep/accounts/types"
	"chronokeep/accounts/util"
)

const (
	MaxOpenConnections    = 20
	MaxIdleConnections    = 20
	MaxConnectionLifetime = time.Minute * 5
	CurrentVersion        = 2
	MaxLoginAttempts      = 4
)

// ErrSessionChanged is returned by UpdateSession when the session no longer has the refresh token
// it was read with, because another refresh, a logout or a lock got there first.
var ErrSessionChanged = errors.New("session changed")

type Database interface {
	// Database Base Functions
	Setup(config *util.Config) error
	SetSetting(name, value string) error
	// Account Functions
	GetAccount(email string) (*types.Account, error)
	GetAccountByID(id int64) (*types.Account, error)
	GetAccounts() ([]types.Account, error)
	GetDeletedAccountIDs() ([]int64, error)
	AddAccount(account types.Account) (*types.Account, error)
	DeleteAccount(id int64) error
	UpdateAccount(account types.Account) error
	ChangePassword(email, newPassword string) error
	ChangeEmail(oldEmail, newEmail string) error
	InvalidPassword(account types.Account) error
	ValidPassword(account types.Account) error
	UnlockAccount(account types.Account) error
	LockAccount(account types.Account) error
	// Access Functions
	SetAccess(account int64, service, accessType string) error
	// Session Functions
	AddSession(session types.Session) error
	GetSession(id string) (*types.Session, error)
	GetSessionByRefresh(refreshHash string) (*types.Session, error)
	UpdateSession(session types.Session, oldRefreshHash string) error
	DeleteSession(id string) error
	DeleteAccountSessions(account int64, keep string) error
	DeleteExpiredSessions() error
	// Close the database
	Close()
}
