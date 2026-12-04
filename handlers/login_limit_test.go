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
	"net/http/httptest"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
)

func TestLoginRateLimiter(t *testing.T) {
	e := echo.New()
	e.IPExtractor = ClientIP()
	e.POST("/account/login", func(c *echo.Context) error {
		return c.NoContent(http.StatusOK)
	}, loginRateLimiter())
	send := func(ip string) int {
		request := httptest.NewRequest(http.MethodPost, "/account/login", nil)
		request.RemoteAddr = ip + ":40000"
		response := httptest.NewRecorder()
		e.ServeHTTP(response, request)
		return response.Code
	}
	t.Log("Testing the burst is allowed.")
	for i := 0; i < loginBurst; i++ {
		assert.Equal(t, http.StatusOK, send("203.0.113.5"), "request %d", i+1)
	}
	t.Log("Testing the next request is refused.")
	assert.Equal(t, http.StatusTooManyRequests, send("203.0.113.5"))
	t.Log("Testing a spoofed X-Forwarded-For doesn't get around the limit.")
	request := httptest.NewRequest(http.MethodPost, "/account/login", nil)
	request.RemoteAddr = "203.0.113.5:40000"
	request.Header.Set(echo.HeaderXForwardedFor, "198.51.100.7")
	response := httptest.NewRecorder()
	e.ServeHTTP(response, request)
	assert.Equal(t, http.StatusTooManyRequests, response.Code)
	t.Log("Testing another address isn't affected.")
	assert.Equal(t, http.StatusOK, send("203.0.113.6"))
	t.Log("Testing clients behind nginx are counted apart.")
	viaNginx := func(ip string) int {
		request := httptest.NewRequest(http.MethodPost, "/account/login", nil)
		request.RemoteAddr = "127.0.0.1:40000"
		request.Header.Set(echo.HeaderXForwardedFor, ip)
		response := httptest.NewRecorder()
		e.ServeHTTP(response, request)
		return response.Code
	}
	assert.Equal(t, http.StatusTooManyRequests, viaNginx("203.0.113.5"), "same client as before")
	for i := 0; i < loginBurst; i++ {
		assert.Equal(t, http.StatusOK, viaNginx("198.51.100.20"), "request %d", i+1)
	}
	assert.Equal(t, http.StatusTooManyRequests, viaNginx("198.51.100.20"))
	assert.Equal(t, http.StatusOK, viaNginx("198.51.100.21"), "another client isn't affected")
}

func TestSpendPasswordCheckTakesAsLongAsARealCheck(t *testing.T) {
	// A login for an unknown email should take about as long as a wrong password, so the
	// timing doesn't show which emails have accounts.
	start := time.Now()
	spendPasswordCheck("guess")
	assert.Greater(t, time.Since(start), 100*time.Millisecond)
}
