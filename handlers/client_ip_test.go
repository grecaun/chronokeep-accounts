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

	"github.com/stretchr/testify/assert"
)

func TestClientIP(t *testing.T) {
	extract := ClientIP()
	request := func(remote string, forwarded ...string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.RemoteAddr = remote
		for _, f := range forwarded {
			r.Header.Add("X-Forwarded-For", f)
		}
		return r
	}

	t.Log("Through nginx, the client's address comes from the header.")
	assert.Equal(t, "203.0.113.5", extract(request("127.0.0.1:50000", "203.0.113.5")))
	assert.Equal(t, "2001:db8::5", extract(request("[::1]:50000", "2001:db8::5")))

	t.Log("Straight from the internet, the header is ignored.")
	assert.Equal(t, "198.51.100.7", extract(request("198.51.100.7:50000", "203.0.113.5")))
	assert.Equal(t, "198.51.100.7", extract(request("198.51.100.7:50000")))

	t.Log("Only loopback is trusted to set the header, not private networks.")
	assert.Equal(t, "10.0.0.9", extract(request("10.0.0.9:50000", "203.0.113.5")))

	t.Log("Addresses a client adds before nginx's own are skipped.")
	assert.Equal(t, "203.0.113.5", extract(request("127.0.0.1:50000", "192.0.2.1, 203.0.113.5")))
	assert.Equal(t, "203.0.113.5", extract(request("127.0.0.1:50000", "127.0.0.1, 203.0.113.5")))

	t.Log("Without the header, a loopback connection is just that.")
	assert.Equal(t, "127.0.0.1", extract(request("127.0.0.1:50000")))
}
