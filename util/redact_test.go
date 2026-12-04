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

package util

import (
	"net/http"
	"strings"
	"testing"
)

func TestRedactBody(t *testing.T) {
	body := `{"email":"a@test.com","password":"hunter22","nested":{"old_password":"x","new_password":"y"},` +
		`"access_token":"t1","refresh_token":"t2","keys":[{"value":"k1","name":"main"}],"key":"k2","count":3}`
	out := RedactBody([]byte(body))
	for _, secret := range []string{"hunter22", `"x"`, `"y"`, "t1", "t2", "k1", "k2"} {
		if strings.Contains(out, secret) {
			t.Errorf("expected %v to be hidden: %v", secret, out)
		}
	}
	for _, kept := range []string{"a@test.com", "main", `"count":3`} {
		if !strings.Contains(out, kept) {
			t.Errorf("expected %v to be kept: %v", kept, out)
		}
	}
	if out := RedactBody([]byte("From=%2B15551234567&Body=hi")); out != "[27 bytes, not JSON]" {
		t.Errorf("expected a body that isn't JSON to be left out, got %v", out)
	}
	if out := RedactBody(nil); out != "" {
		t.Errorf("expected an empty body to stay empty, got %v", out)
	}
}

func TestRedactHeader(t *testing.T) {
	header := http.Header{}
	header.Set("Authorization", "Bearer secret")
	header.Set("Cookie", "session=secret")
	header.Set("Content-Type", "application/json")
	out := RedactHeader(header)
	if out.Get("Authorization") != hidden || out.Get("Cookie") != hidden {
		t.Errorf("expected authorization and cookies to be hidden: %v", out)
	}
	if out.Get("Content-Type") != "application/json" {
		t.Errorf("expected other headers to be kept: %v", out)
	}
	if header.Get("Authorization") != "Bearer secret" {
		t.Errorf("expected the request's own headers to be left alone")
	}
}
