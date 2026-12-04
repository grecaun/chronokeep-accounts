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
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

const hidden = "[hidden]"

// RedactBody hides passwords, tokens and keys in a JSON request or response body so it can be logged.
// A body that isn't JSON can't be checked, so only its size is shown.
func RedactBody(body []byte) string {
	if len(body) == 0 {
		return ""
	}
	var parsed any
	if err := json.Unmarshal(body, &parsed); err != nil {
		return fmt.Sprintf("[%v bytes, not JSON]", len(body))
	}
	out, err := json.Marshal(redact(parsed))
	if err != nil {
		return fmt.Sprintf("[%v bytes]", len(body))
	}
	return string(out)
}

// RedactHeader copies a request's headers with the authorization and cookies hidden.
func RedactHeader(header http.Header) http.Header {
	out := header.Clone()
	for _, name := range []string{"Authorization", "Cookie"} {
		if out.Get(name) != "" {
			out.Set(name, hidden)
		}
	}
	return out
}

func redact(value any) any {
	switch v := value.(type) {
	case map[string]any:
		for name, inner := range v {
			if _, isString := inner.(string); isString && secretField(name) {
				v[name] = hidden
			} else {
				v[name] = redact(inner)
			}
		}
	case []any:
		for i := range v {
			v[i] = redact(v[i])
		}
	}
	return value
}

// secretField is whether a JSON field holds a secret: any password or token, and the key fields, which
// hold API key values.
func secretField(name string) bool {
	name = strings.ToLower(name)
	return strings.Contains(name, "password") || strings.Contains(name, "token") || name == "key" || name == "value"
}
