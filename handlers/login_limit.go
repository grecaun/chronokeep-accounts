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

package handlers

import (
	"net/http"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"golang.org/x/crypto/bcrypt"
)

const (
	// loginRate is how many login or refresh requests an IP address can make each second once its
	// burst is used up: one every six seconds, so ten a minute.
	loginRate = 1.0 / 6.0
	// loginBurst is how many requests an IP address can make at once before it's slowed down.
	loginBurst = 10
)

// loginRateLimiter limits how often each IP address can try to log in or refresh a token. Each
// login with a real email costs about a second of bcrypt work, so without a limit a stream of
// guesses could tie up the server, and many guesses could be sent at once before an account locks.
// The IP comes from ClientIP, so clients behind nginx are counted apart but nobody else can fake
// theirs with X-Forwarded-For.
func loginRateLimiter() echo.MiddlewareFunc {
	return middleware.RateLimiterWithConfig(middleware.RateLimiterConfig{
		Store: middleware.NewRateLimiterMemoryStoreWithConfig(middleware.RateLimiterMemoryStoreConfig{
			Rate:      loginRate,
			Burst:     loginBurst,
			ExpiresIn: 10 * time.Minute,
		}),
		DenyHandler: func(c *echo.Context, identifier string, err error) error {
			return getAPIError(c, http.StatusTooManyRequests, "Too Many Login Attempts", err)
		},
	})
}

// dummyPasswordHash is checked against when a login's email doesn't match an account, so the
// response takes as long as a wrong password for a real account. Without it, how quickly a login
// failed would show whether the email has an account. It uses the same cost as stored passwords.
var dummyPasswordHash, _ = bcrypt.GenerateFromPassword([]byte("not a real account password"), 14)

// spendPasswordCheck does the same bcrypt work as checking a real password, and ignores the result.
func spendPasswordCheck(password string) {
	_ = bcrypt.CompareHashAndPassword(dummyPasswordHash, []byte(password))
}
