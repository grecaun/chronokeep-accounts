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

import "github.com/labstack/echo/v5"

// ClientIP finds the IP address a request really came from, for rate limits, probe bans and logs.
//
// Behind nginx every connection comes from the loopback address, so without this every client
// would look the same. nginx puts the client's address in X-Forwarded-For, so the header is used,
// but only when the connection itself comes from the loopback address. A connection from anywhere
// else uses its own address, since anyone could put anything in the header. nginx has to set the
// header with "proxy_set_header X-Forwarded-For $remote_addr;" so a client can't add to it.
func ClientIP() echo.IPExtractor {
	return echo.ExtractIPFromXFFHeader(
		echo.TrustLoopback(true),
		echo.TrustLinkLocal(false),
		echo.TrustPrivateNet(false),
	)
}
