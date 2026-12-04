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
	"chronokeep/accounts/auth"
	"chronokeep/accounts/types"
	"errors"
	"net/http"
	"time"

	"github.com/labstack/echo/v5"

	log "github.com/sirupsen/logrus"
)

func (h Handler) GetAccount(c *echo.Context) error {
	var request types.GetAccountRequest
	err := c.Bind(&request)
	if err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request", nil)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	// only allow admins to look at accounts not their own
	if "admin" != account.Type && request.Email != nil && account.Email != *request.Email {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	if request.Email != nil {
		account, err = database.GetAccount(*request.Email)
		if err != nil {
			return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
		}
		if account == nil {
			return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
		}
	}
	return c.JSON(http.StatusOK, types.GetAccountResponse{
		Account: *account,
	})
}

func (h Handler) GetAccounts(c *echo.Context) error {
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	if "admin" != account.Type {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	accounts, err := database.GetAccounts()
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	return c.JSON(http.StatusOK, types.GetAllAccountsResponse{
		Accounts: accounts,
	})
}

func (h Handler) AddAccount(c *echo.Context) error {
	var request types.AddAccountRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	// Only admins can add accounts.
	if "admin" != account.Type {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	if err = request.Account.Validate(h.validate); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Account Information", err)
	}
	if len(request.Password) < 8 {
		return getAPIError(c, http.StatusBadRequest, "Minimum Password Length (8) Not Met", nil)
	}
	password, err := auth.HashPassword(request.Password)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	request.Account.Password = password
	account, err = database.AddAccount(request.Account)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Unable To Add Account", err)
	}
	return c.JSON(http.StatusOK, types.ModifyAccountResponse{
		Account: *account,
	})
}

func (h Handler) UpdateAccount(c *echo.Context) error {
	var request types.UpdateAccountRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	if err = request.Account.Validate(h.validate); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Account Information", err)
	}
	// Only admins and the owner of an account can update it.
	if "admin" != account.Type && account.Email != request.Account.Email {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	acc, err := database.GetAccount(request.Account.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	if acc == nil {
		return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
	}
	// Only admins can change an account's type.
	if "admin" != account.Type {
		request.Account.Type = acc.Type
	}
	err = database.UpdateAccount(request.Account)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Unable To Update Account", err)
	}
	account, err = database.GetAccount(request.Account.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	return c.JSON(http.StatusOK, types.ModifyAccountResponse{
		Account: *account,
	})
}

func (h Handler) SetAccess(c *echo.Context) error {
	var request types.SetAccessRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	// Only admins can change which APIs an account can use.
	if "admin" != account.Type {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	if err = h.validate.Struct(request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Bad Request", err)
	}
	// An empty type takes the access away, anything else has to be a type the API knows about.
	if request.Type != "" {
		if err = types.ValidateAccess(request.Service, request.Type); err != nil {
			return getAPIError(c, http.StatusBadRequest, "Invalid Access", err)
		}
	} else if _, ok := types.ServiceTypes[request.Service]; !ok {
		return getAPIError(c, http.StatusBadRequest, "Invalid Access", errors.New("unknown api"))
	}
	toChange, err := database.GetAccount(request.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if toChange == nil {
		return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
	}
	err = database.SetAccess(toChange.Identifier, request.Service, request.Type)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	toChange, err = database.GetAccount(request.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	return c.JSON(http.StatusOK, types.ModifyAccountResponse{
		Account: *toChange,
	})
}

func (h Handler) DeleteAccount(c *echo.Context) error {
	var request types.DeleteAccountRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	err = h.validate.Struct(request)
	if len(request.Email) < 2 || err != nil {
		return getAPIError(c, http.StatusBadRequest, "Bad Request", err)
	}
	// Only admins and the owner of an account can delete it.
	if "admin" != account.Type && account.Email != request.Email {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	account, err = database.GetAccount(request.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if account == nil {
		return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
	}
	err = database.DeleteAccount(account.Identifier)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	return c.NoContent(http.StatusOK)
}

func (h Handler) ChangePassword(c *echo.Context) error {
	var request types.ChangePasswordRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, session, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	if len(request.NewPassword) == 0 && len(request.OldPassword) == 0 && len(request.Email) == 0 {
		return getAPIError(c, http.StatusBadRequest, "Empty Request", nil)
	}
	if len(request.NewPassword) < 8 {
		return getAPIError(c, http.StatusBadRequest, "Minimum Password Length (8) Not Met", nil)
	}
	hashedPassword, err := auth.HashPassword(request.NewPassword)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	// If the user is changing their own password they need to know their old password.
	if request.Email == "" || account.Email == request.Email {
		// Verify they knew their old password.
		err = auth.VerifyPassword(account.Password, request.OldPassword)
		if err != nil {
			return getAPIError(c, http.StatusUnauthorized, "Invalid Credentials", err)
		}
		err = database.ChangePassword(account.Email, hashedPassword)
		if err != nil {
			return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
		}
		// Log out everywhere else, but not the device that changed it.
		err = database.DeleteAccountSessions(account.Identifier, session.Identifier)
		if err != nil {
			return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
		}
		return c.NoContent(http.StatusOK)
		// Otherwise if an admin is changing a password for a user let them.
	} else if "admin" == account.Type {
		account, err = database.GetAccount(request.Email)
		if err != nil {
			return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
		}
		if account == nil {
			return getAPIError(c, http.StatusNotFound, "Unknown Email", nil)
		}
		err = database.ChangePassword(request.Email, hashedPassword)
		if err != nil {
			return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
		}
		// Admin should log the person out when changing their password
		err = database.DeleteAccountSessions(account.Identifier, "")
		if err != nil {
			return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
		}
		return c.NoContent(http.StatusOK)
	}
	// Not their own account and not an admin, unauthorized.
	return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
}

func (h Handler) ChangeEmail(c *echo.Context) error {
	var request types.ChangeEmailRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	if err = h.validate.Struct(request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Email(s)", err)
	}
	// Only let admins change emails.
	if "admin" != account.Type {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", errors.New("not admin"))
	}
	account, err = database.GetAccount(request.OldEmail)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Error Retrieving Account", err)
	}
	if account == nil {
		return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
	}
	err = database.ChangeEmail(request.OldEmail, request.NewEmail)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	// The account has to log in again with its new email.
	err = database.DeleteAccountSessions(account.Identifier, "")
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	return c.NoContent(http.StatusOK)
}

func (h Handler) Login(c *echo.Context) error {
	log.Info("Logging in.")
	var request types.LoginRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	started := time.Now()
	account, status, err := checkLogin(request)
	if status != http.StatusOK {
		// Every failed login takes the same time and gets the same answer, whatever the reason, so
		// neither shows whether the email has an account or the account is locked.
		time.Sleep(time.Until(started.Add(loginFailureTime)))
		if status == http.StatusInternalServerError {
			return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
		}
		return getAPIError(c, http.StatusUnauthorized, "Invalid Credentials", err)
	}
	log.Info("Starting session.")
	tokens, err := startSession(*account)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Token Generation Error", err)
	}
	return c.JSON(http.StatusOK, tokens)
}

func (h Handler) Logout(c *echo.Context) error {
	_, session, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	// Only this device is logged out.
	err = database.DeleteSession(session.Identifier)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	return c.NoContent(http.StatusOK)
}

func (h Handler) Refresh(c *echo.Context) error {
	request := types.RefreshTokenRequest{}
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	if request.RefreshToken == "" {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", errors.New("no refresh token"))
	}
	// Each refresh token only works once, so an old one, or one from a session that's logged out
	// or expired, won't be found.
	session, err := database.GetSessionByRefresh(auth.HashRefreshToken(request.RefreshToken))
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if session == nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", errors.New("session not found"))
	}
	account, err := database.GetAccountByID(session.AccountIdentifier)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if account == nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", errors.New("account not found"))
	}
	if account.Locked {
		err = database.DeleteAccountSessions(account.Identifier, "")
		if err != nil {
			return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
		}
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", errors.New("account locked"))
	}
	refresh, err := auth.NewRefreshToken()
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Token Generation Error", err)
	}
	now := time.Now()
	token, err := auth.CreateAccessToken(signingKey, *account, session.Identifier, now)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Token Generation Error", err)
	}
	session.RefreshHash = auth.HashRefreshToken(refresh)
	session.ExpiresAt = now.Add(auth.RefreshWindow).Unix()
	err = database.UpdateSession(*session)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	return c.JSON(http.StatusOK, types.LoginResponse{
		Token:   token,
		Refresh: refresh,
	})
}

// Lock locks an account until an admin unlocks it. The first account, the one made when the
// accounts API was set up, can't be locked, so there's always an admin who can unlock the others.
func (h Handler) Lock(c *echo.Context) error {
	var request types.DeleteAccountRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	// Only let admins lock accounts.
	if "admin" != account.Type {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	err = h.validate.Struct(request)
	if len(request.Email) < 2 || err != nil {
		return getAPIError(c, http.StatusBadRequest, "Bad Request", err)
	}
	toLock, err := database.GetAccount(request.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if toLock == nil {
		return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
	}
	accounts, err := database.GetAccounts()
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	// accounts are ordered by id, so the first one is the oldest
	if 0 < len(accounts) && accounts[0].Identifier == toLock.Identifier {
		return getAPIError(c, http.StatusForbidden, "First Account Cannot Be Locked", nil)
	}
	err = database.LockAccount(*toLock)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	return c.NoContent(http.StatusOK)
}

func (h Handler) Unlock(c *echo.Context) error {
	var request types.DeleteAccountRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	account, _, err := verifyToken(c.Request())
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	// Only let admins unlock accounts.
	if "admin" != account.Type {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized", nil)
	}
	err = h.validate.Struct(request)
	if len(request.Email) < 2 || err != nil {
		return getAPIError(c, http.StatusBadRequest, "Bad Request", err)
	}
	toUnlock, err := database.GetAccount(request.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if toUnlock == nil {
		return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
	}
	err = database.UnlockAccount(*toUnlock)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	return c.NoContent(http.StatusOK)
}
