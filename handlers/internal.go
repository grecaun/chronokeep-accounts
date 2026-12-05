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
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"

	"github.com/labstack/echo/v5"
)

// InternalKeyHeader is the header every call to the internal API has to send INTERNAL_KEY in.
const InternalKeyHeader = "X-Internal-Key"

// InternalKeyMessage is the error message sent when the internal key is missing or wrong, so the
// other APIs can tell it apart from a token that isn't accepted.
const InternalKeyMessage = "Internal Key Missing Or Wrong"

// InternalKeyCheck turns away any call to the internal API that doesn't have the internal key. The
// firewall should already keep everyone else out; this is in case it doesn't.
func InternalKeyCheck(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c *echo.Context) error {
		key := c.Request().Header.Get(InternalKeyHeader)
		if 1 != subtle.ConstantTimeCompare([]byte(key), []byte(config.InternalKey)) {
			return getAPIError(c, http.StatusUnauthorized, InternalKeyMessage, errors.New("internal key missing or wrong"))
		}
		return next(c)
	}
}

// Verify is called by another API with an access token one of its callers sent it. It answers with
// the account the token belongs to and its type on that API, or refuses the token.
func (h Handler) Verify(c *echo.Context) error {
	var request types.VerifyRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	if err := h.validate.Struct(request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Bad Request", err)
	}
	if _, ok := types.ServiceTypes[request.Service]; !ok {
		return getAPIError(c, http.StatusBadRequest, "Unknown API", errors.New("unknown api: "+request.Service))
	}
	account, _, err := checkAccessToken(request.Token)
	if err != nil {
		return getAPIError(c, http.StatusUnauthorized, "Unauthorized Token", err)
	}
	accessType := account.ServiceType(request.Service)
	if accessType == "" {
		return getAPIError(c, http.StatusForbidden, "No Access", errors.New("account can't use "+request.Service))
	}
	return c.JSON(http.StatusOK, types.VerifyResponse{
		Account: *account,
		Type:    accessType,
	})
}

// InternalGetAccount lets another API look up an account by email or id, such as when linking one
// account to another.
func (h Handler) InternalGetAccount(c *echo.Context) error {
	var request types.InternalAccountRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	var account *types.Account
	var err error
	if request.Email != nil {
		account, err = database.GetAccount(*request.Email)
	} else if request.Identifier != nil {
		account, err = database.GetAccountByID(*request.Identifier)
	} else {
		return getAPIError(c, http.StatusBadRequest, "Email Or ID Required", nil)
	}
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if account == nil {
		return getAPIError(c, http.StatusNotFound, "Account Not Found", nil)
	}
	return c.JSON(http.StatusOK, types.GetAccountResponse{
		Account: *account,
	})
}

// InternalGetAccounts lets another API list every account.
func (h Handler) InternalGetAccounts(c *echo.Context) error {
	accounts, err := database.GetAccounts()
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	return c.JSON(http.StatusOK, types.GetAllAccountsResponse{
		Accounts: accounts,
	})
}

// InternalGetInactiveAccounts tells another API which accounts' keys to stop taking: accounts that
// were deleted, were locked by an admin, or can't use that API anymore. Keys belong to the other API,
// so it asks every so often instead of checking with the accounts API on every call.
func (h Handler) InternalGetInactiveAccounts(c *echo.Context) error {
	var request types.InactiveAccountsRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	if err := h.validate.Struct(request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Bad Request", err)
	}
	if _, ok := types.ServiceTypes[request.Service]; !ok {
		return getAPIError(c, http.StatusBadRequest, "Unknown API", errors.New("unknown api: "+request.Service))
	}
	inactive, err := database.GetDeletedAccountIDs()
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	accounts, err := database.GetAccounts()
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	for _, account := range accounts {
		// A lock from wrong passwords runs out on its own and doesn't stop the account's keys.
		if account.LockedByAdmin() || account.ServiceType(request.Service) == "" {
			inactive = append(inactive, account.Identifier)
		}
	}
	return c.JSON(http.StatusOK, types.InactiveAccountsResponse{
		Accounts: inactive,
	})
}

// InternalAddAccount lets another API add an account that can only use that API, such as results
// making a registration account for someone to link to theirs. It can't make admins.
func (h Handler) InternalAddAccount(c *echo.Context) error {
	var request types.InternalAddAccountRequest
	if err := c.Bind(&request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Request Body", err)
	}
	if err := h.validate.Struct(request); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Account Information", err)
	}
	if "admin" == request.Type {
		return getAPIError(c, http.StatusBadRequest, "Admins Can't Be Added Here", nil)
	}
	account := types.Account{
		Name:   request.Name,
		Email:  request.Email,
		Type:   "user",
		Access: map[string]string{request.Service: request.Type},
	}
	if err := account.Validate(h.validate); err != nil {
		return getAPIError(c, http.StatusBadRequest, "Invalid Account Information", err)
	}
	if len(request.Password) < 8 {
		return getAPIError(c, http.StatusBadRequest, "Minimum Password Length (8) Not Met", nil)
	}
	existing, err := database.GetAccount(request.Email)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Database Error", err)
	}
	if existing != nil {
		return getAPIError(c, http.StatusConflict, "Account Already Exists", nil)
	}
	password, err := auth.HashPassword(request.Password)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Server Error", err)
	}
	account.Password = password
	added, err := database.AddAccount(account)
	if err != nil {
		return getAPIError(c, http.StatusInternalServerError, "Unable To Add Account", err)
	}
	return c.JSON(http.StatusOK, types.GetAccountResponse{
		Account: *added,
	})
}

// PublicKey hands out the key access tokens are checked with. Nothing uses it yet, but it lets an
// API check tokens itself later on instead of calling Verify for each one.
func (h Handler) PublicKey(c *echo.Context) error {
	return c.JSON(http.StatusOK, types.PublicKeyResponse{
		Algorithm: "EdDSA",
		Key:       base64.StdEncoding.EncodeToString(publicKey),
	})
}
