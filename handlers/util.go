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
	"strings"
	"time"

	"github.com/labstack/echo/v5"
	log "github.com/sirupsen/logrus"
)

// APIError holds information on an error from the API
type APIError struct {
	Message string `json:"message,omitempty"`
}

func getAPIError(c *echo.Context, code int, message string, err error) error {
	log.WithFields(log.Fields{
		"message": message,
		"error":   err,
		"code":    code,
	}).Error("API Error.")
	return c.JSON(code, APIError{Message: message})
}

func retrieveToken(r *http.Request) (string, error) {
	bearToken := r.Header.Get("Authorization")
	strArr := strings.Split(bearToken, " ")
	if len(strArr) != 2 {
		return "", errors.New("unknown authorization header")
	}
	return strArr[1], nil
}

// checkAccessToken checks an access token and returns the account and session it belongs to. It
// fails if the token's been tampered with or has expired, if the session's been closed by logging
// out, or if the account's been deleted or locked by an admin.
func checkAccessToken(token string) (*types.Account, *types.Session, error) {
	claims, err := auth.ParseAccessToken(publicKey, token)
	if err != nil {
		return nil, nil, err
	}
	id, err := claims.AccountIdentifier()
	if err != nil {
		return nil, nil, err
	}
	session, err := database.GetSession(claims.Session)
	if err != nil {
		return nil, nil, err
	}
	if session == nil {
		return nil, nil, errors.New("session not found")
	}
	if session.AccountIdentifier != id {
		return nil, nil, errors.New("session belongs to another account")
	}
	account, err := database.GetAccountByID(id)
	if err != nil {
		return nil, nil, err
	}
	if account == nil {
		return nil, nil, errors.New("account not found")
	}
	if account.LockedByAdmin() {
		return nil, nil, errors.New("account locked")
	}
	return account, session, nil
}

// verifyToken checks the access token in a request's Authorization header.
func verifyToken(r *http.Request) (*types.Account, *types.Session, error) {
	token, err := retrieveToken(r)
	if err != nil {
		return nil, nil, err
	}
	return checkAccessToken(token)
}

// startSession logs an account in on a new device and returns its tokens.
func startSession(account types.Account) (*types.LoginResponse, error) {
	id, err := auth.NewSessionID()
	if err != nil {
		return nil, err
	}
	refresh, err := auth.NewRefreshToken()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	token, err := auth.CreateAccessToken(signingKey, account, id, now)
	if err != nil {
		return nil, err
	}
	err = database.AddSession(types.Session{
		Identifier:        id,
		AccountIdentifier: account.Identifier,
		RefreshHash:       auth.HashRefreshToken(refresh),
		ExpiresAt:         now.Add(auth.RefreshWindow).Unix(),
	})
	if err != nil {
		return nil, err
	}
	return &types.LoginResponse{
		Token:   token,
		Refresh: refresh,
	}, nil
}
