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
	"math"
	"time"

	"chronokeep/accounts/types"
)

const (
	// FirstLockout is how long an account is locked the first time. Each lock after that, without a
	// successful login in between, is twice as long as the one before, up to MaxLockout.
	FirstLockout = time.Minute * 15
	MaxLockout   = time.Hour * 24
	// LockedForever is the LockedUntil of an account an admin locked. It stays locked until an admin
	// unlocks it.
	LockedForever int64 = math.MaxInt64
)

// LockoutLength is how long an account is locked for the given lock in a row (1 for the first).
func LockoutLength(lockouts int) time.Duration {
	length := FirstLockout
	for i := 1; i < lockouts && length < MaxLockout; i++ {
		length *= 2
	}
	return min(length, MaxLockout)
}

// FailedLogin updates an account for another wrong password. Once it has had more than
// MaxLoginAttempts wrong passwords it's locked, for longer each time it's locked again.
func FailedLogin(account *types.Account, now time.Time) {
	account.WrongPassAttempts++
	if !account.Locked && account.WrongPassAttempts > MaxLoginAttempts {
		account.Locked = true
		account.Lockouts++
		account.LockedUntil = now.Add(LockoutLength(account.Lockouts)).Unix()
	}
}
