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

package types

// Session is a single login on a device. Each login gets its own session, so an account can be
// logged in on more than one device. Logging out, locking the account or changing its password
// deletes sessions, which stops their tokens from working.
type Session struct {
	Identifier        string
	AccountIdentifier int64
	// RefreshHash is a hash of the session's refresh token. The token itself is never stored.
	RefreshHash string
	// ExpiresAt is when the refresh token stops working, in Unix seconds.
	ExpiresAt int64
}
