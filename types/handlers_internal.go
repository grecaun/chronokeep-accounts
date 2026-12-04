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

/*
	Requests and responses for the internal API, which only the other Chronokeep APIs can reach.
*/

// VerifyRequest Struct used by an API to check an access token one of its callers sent it.
type VerifyRequest struct {
	Token   string `json:"token" validate:"required"`
	Service string `json:"service" validate:"required"`
}

// VerifyResponse Struct used to tell an API whose token it was given and what type of account it
// is on that API.
type VerifyResponse struct {
	Account Account `json:"account"`
	Type    string  `json:"type"`
}

// InternalAccountRequest Struct used by an API to look up an account by its email or id.
type InternalAccountRequest struct {
	Email      *string `json:"email"`
	Identifier *int64  `json:"id"`
}

// InternalAddAccountRequest Struct used by an API to add an account that can only use that API,
// such as a registration account linked to the account that made it.
type InternalAddAccountRequest struct {
	Name     string `json:"name" validate:"required"`
	Email    string `json:"email" validate:"required,email"`
	Password string `json:"password"`
	Service  string `json:"service" validate:"required"`
	Type     string `json:"type" validate:"required"`
}

// PublicKeyResponse Struct used to hand out the key that signs access tokens, so an API could
// check them itself.
type PublicKeyResponse struct {
	Algorithm string `json:"algorithm"`
	Key       string `json:"key"`
}
