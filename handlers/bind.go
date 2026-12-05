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
	"github.com/go-playground/validator/v10"
	"github.com/labstack/echo/v5"
)

// Handler Struct for using methods for handling information.
type Handler struct {
	validate *validator.Validate
}

func (h Handler) Bind(group *echo.Group) {
	// Account Login
	limiter := loginRateLimiter()
	group.POST("/account/login", h.Login, limiter)
	group.POST("/account/refresh", h.Refresh, limiter)
}

func (h Handler) BindRestricted(group *echo.Group) {
	// Account handlers
	group.POST("/account", h.GetAccount)
	group.GET("/account/all", h.GetAccounts)
	group.POST("/account/logout", h.Logout)
	group.POST("/account/add", h.AddAccount)
	group.PUT("/account/update", h.UpdateAccount)
	group.PUT("/account/access", h.SetAccess)
	group.PUT("/account/password", h.ChangePassword)
	group.PUT("/account/email", h.ChangeEmail)
	group.POST("/account/lock", h.Lock)
	group.POST("/account/unlock", h.Unlock)
	group.DELETE("/account/delete", h.DeleteAccount)
}

// BindInternal sets up the calls only the other Chronokeep APIs can make. They're served on their
// own port, which the firewall keeps everyone else away from.
func (h Handler) BindInternal(group *echo.Group) {
	group.Use(InternalKeyCheck)
	group.POST("/verify", h.Verify)
	group.POST("/account", h.InternalGetAccount)
	group.GET("/accounts", h.InternalGetAccounts)
	group.POST("/accounts/inactive", h.InternalGetInactiveAccounts)
	group.POST("/account/add", h.InternalAddAccount)
	group.GET("/key", h.PublicKey)
}
