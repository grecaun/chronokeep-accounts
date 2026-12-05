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
	"chronokeep/accounts/util"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/labstack/echo/v5"
	"github.com/stretchr/testify/assert"
)

const (
	testInternalKey = "internal-key-for-tests-only"
	userEmail       = "runner@test.com"
	adminEmail      = "admin@test.com"
)

// testHash is hashed once; bcrypt at cost 14 is too slow to do for every account.
var testHash, _ = auth.HashPassword("password")

func setupTests(t *testing.T) Handler {
	key, err := auth.NewSigningKey()
	if err != nil {
		t.Fatalf("Error making signing key: %v", err)
	}
	err = Setup(&util.Config{
		DBName:      filepath.Join(t.TempDir(), "accounts_test.sqlite"),
		DBDriver:    "sqlite",
		AdminEmail:  adminEmail,
		AdminName:   "Admin",
		AdminPass:   "password",
		SigningKey:  key,
		InternalKey: testInternalKey,
	})
	if err != nil {
		t.Fatalf("Error setting up: %v", err)
	}
	t.Cleanup(Finalize)
	loginFailureTime = 0
	_, err = database.AddAccount(types.Account{
		Name:     "Runner",
		Email:    userEmail,
		Type:     "user",
		Password: testHash,
		Access:   map[string]string{"results": "paid"},
	})
	if err != nil {
		t.Fatalf("Error adding account: %v", err)
	}
	h := Handler{}
	h.Setup()
	return h
}

// call runs a handler with a JSON body and an optional access token.
func call(t *testing.T, handler echo.HandlerFunc, body interface{}, token string) *httptest.ResponseRecorder {
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("Error encoding body: %v", err)
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(encoded)))
	request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	if token != "" {
		request.Header.Set(echo.HeaderAuthorization, "Bearer "+token)
	}
	response := httptest.NewRecorder()
	assert.NoError(t, handler(echo.New().NewContext(request, response)))
	return response
}

func login(t *testing.T, h Handler, email, password string) types.LoginResponse {
	response := call(t, h.Login, types.LoginRequest{Email: email, Password: password}, "")
	if !assert.Equal(t, http.StatusOK, response.Code) {
		t.FailNow()
	}
	var tokens types.LoginResponse
	assert.NoError(t, json.Unmarshal(response.Body.Bytes(), &tokens))
	return tokens
}

func verify(t *testing.T, h Handler, token, service string) *httptest.ResponseRecorder {
	return call(t, h.Verify, types.VerifyRequest{Token: token, Service: service}, "")
}

func TestLoginVerifyRefreshLogout(t *testing.T) {
	h := setupTests(t)
	tokens := login(t, h, userEmail, "password")

	t.Log("Verifying for an API the account can use.")
	response := verify(t, h, tokens.Token, "results")
	if assert.Equal(t, http.StatusOK, response.Code) {
		var verified types.VerifyResponse
		assert.NoError(t, json.Unmarshal(response.Body.Bytes(), &verified))
		assert.Equal(t, userEmail, verified.Account.Email)
		assert.Equal(t, "paid", verified.Type)
		assert.NotContains(t, response.Body.String(), "password")
	}
	assert.Equal(t, http.StatusForbidden, verify(t, h, tokens.Token, "remote").Code, "no remote access")
	assert.Equal(t, http.StatusBadRequest, verify(t, h, tokens.Token, "unknown").Code)
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, tokens.Refresh, "results").Code, "refresh token isn't an access token")

	t.Log("Refreshing.")
	response = call(t, h.Refresh, types.RefreshTokenRequest{RefreshToken: tokens.Refresh}, "")
	if !assert.Equal(t, http.StatusOK, response.Code) {
		return
	}
	var refreshed types.LoginResponse
	assert.NoError(t, json.Unmarshal(response.Body.Bytes(), &refreshed))
	assert.NotEqual(t, tokens.Refresh, refreshed.Refresh)
	assert.Equal(t, http.StatusOK, verify(t, h, refreshed.Token, "results").Code)
	assert.Equal(t, http.StatusUnauthorized, call(t, h.Refresh, types.RefreshTokenRequest{RefreshToken: tokens.Refresh}, "").Code, "refresh tokens only work once")
	assert.Equal(t, http.StatusUnauthorized, call(t, h.Refresh, types.RefreshTokenRequest{}, "").Code)

	t.Log("Logging out.")
	assert.Equal(t, http.StatusOK, call(t, h.Logout, nil, refreshed.Token).Code)
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, refreshed.Token, "results").Code, "logout works at once")
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, tokens.Token, "results").Code, "older token from the same session")
	assert.Equal(t, http.StatusUnauthorized, call(t, h.Refresh, types.RefreshTokenRequest{RefreshToken: refreshed.Refresh}, "").Code)
}

func TestSessionsAreSeparate(t *testing.T) {
	h := setupTests(t)
	first := login(t, h, userEmail, "password")
	second := login(t, h, userEmail, "password")
	assert.Equal(t, http.StatusOK, call(t, h.Logout, nil, first.Token).Code)
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, first.Token, "results").Code)
	assert.Equal(t, http.StatusOK, verify(t, h, second.Token, "results").Code, "other device stays logged in")
}

func TestLoginFailures(t *testing.T) {
	h := setupTests(t)
	wrong := call(t, h.Login, types.LoginRequest{Email: userEmail, Password: "wrong password"}, "")
	unknown := call(t, h.Login, types.LoginRequest{Email: "nobody@test.com", Password: "password"}, "")
	assert.Equal(t, http.StatusUnauthorized, wrong.Code)
	assert.Equal(t, wrong.Code, unknown.Code)
	assert.Equal(t, wrong.Body.String(), unknown.Body.String(), "same answer either way")
}

func TestWrongPasswordLockKeepsSessions(t *testing.T) {
	h := setupTests(t)
	tokens := login(t, h, userEmail, "password")
	for i := 0; i < 5; i++ {
		assert.Equal(t, http.StatusUnauthorized, call(t, h.Login, types.LoginRequest{Email: userEmail, Password: "wrong password"}, "").Code)
	}
	assert.Equal(t, http.StatusUnauthorized, call(t, h.Login, types.LoginRequest{Email: userEmail, Password: "password"}, "").Code, "locked")
	t.Log("Someone guessing the password can't log the owner out.")
	assert.Equal(t, http.StatusOK, verify(t, h, tokens.Token, "results").Code)
	assert.Equal(t, http.StatusOK, call(t, h.Refresh, types.RefreshTokenRequest{RefreshToken: tokens.Refresh}, "").Code)

	t.Log("Unlocking.")
	admin := login(t, h, adminEmail, "password")
	assert.Equal(t, http.StatusUnauthorized, call(t, h.Unlock, types.DeleteAccountRequest{Email: userEmail}, tokens.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.Unlock, types.DeleteAccountRequest{Email: userEmail}, admin.Token).Code)
	login(t, h, userEmail, "password")
}

func TestAdminLock(t *testing.T) {
	h := setupTests(t)
	tokens := login(t, h, userEmail, "password")
	admin := login(t, h, adminEmail, "password")

	assert.Equal(t, http.StatusUnauthorized, call(t, h.Lock, types.DeleteAccountRequest{Email: adminEmail}, tokens.Token).Code)
	assert.Equal(t, http.StatusForbidden, call(t, h.Lock, types.DeleteAccountRequest{Email: adminEmail}, admin.Token).Code, "first account")
	assert.Equal(t, http.StatusNotFound, call(t, h.Lock, types.DeleteAccountRequest{Email: "nobody@test.com"}, admin.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.Lock, types.DeleteAccountRequest{Email: userEmail}, admin.Token).Code)
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, tokens.Token, "results").Code, "locking logs out")
	assert.Equal(t, http.StatusUnauthorized, call(t, h.Login, types.LoginRequest{Email: userEmail, Password: "password"}, "").Code, "locked")

	t.Log("An admin lock doesn't run out.")
	locked, err := database.GetAccount(userEmail)
	if assert.NoError(t, err) && assert.NotNil(t, locked) {
		locked.CheckLock(time.Now().Add(time.Hour * 24 * 365))
		assert.True(t, locked.Locked)
	}

	assert.Equal(t, http.StatusOK, call(t, h.Unlock, types.DeleteAccountRequest{Email: userEmail}, admin.Token).Code)
	login(t, h, userEmail, "password")
}

func TestFirstAccountAndLastAdminAreProtected(t *testing.T) {
	h := setupTests(t)
	first := login(t, h, adminEmail, "password")
	_, err := database.AddAccount(types.Account{Name: "Second", Email: "second@test.com", Type: "admin", Password: testHash})
	if !assert.NoError(t, err) {
		return
	}
	second := login(t, h, "second@test.com", "password")

	t.Log("Another admin can't take the first account away.")
	assert.Equal(t, http.StatusForbidden, call(t, h.DeleteAccount, types.DeleteAccountRequest{Email: adminEmail}, second.Token).Code)
	assert.Equal(t, http.StatusForbidden, call(t, h.UpdateAccount, types.UpdateAccountRequest{Account: types.Account{Name: "Admin", Email: adminEmail, Type: "user"}}, second.Token).Code)
	assert.Equal(t, http.StatusForbidden, call(t, h.ChangePassword, types.ChangePasswordRequest{Email: adminEmail, NewPassword: "taken over"}, second.Token).Code)
	assert.Equal(t, http.StatusForbidden, call(t, h.ChangeEmail, types.ChangeEmailRequest{OldEmail: adminEmail, NewEmail: "mine@test.com"}, second.Token).Code)
	login(t, h, adminEmail, "password")

	t.Log("The first account can still change its own email.")
	assert.Equal(t, http.StatusOK, call(t, h.ChangeEmail, types.ChangeEmailRequest{OldEmail: adminEmail, NewEmail: "first@test.com"}, first.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.ChangeEmail, types.ChangeEmailRequest{OldEmail: "first@test.com", NewEmail: adminEmail}, login(t, h, "first@test.com", "password").Token).Code)

	t.Log("The last admin who can log in can't be locked, demoted or deleted.")
	first = login(t, h, adminEmail, "password")
	assert.Equal(t, http.StatusOK, call(t, h.Lock, types.DeleteAccountRequest{Email: "second@test.com"}, first.Token).Code)
	firstAccount, err := database.GetAccount(adminEmail)
	if assert.NoError(t, err) && assert.NotNil(t, firstAccount) {
		last, err := isLastAdmin(*firstAccount)
		assert.NoError(t, err)
		assert.True(t, last)
	}
	assert.Equal(t, http.StatusOK, call(t, h.Unlock, types.DeleteAccountRequest{Email: "second@test.com"}, first.Token).Code)
	if assert.NoError(t, err) && assert.NotNil(t, firstAccount) {
		last, err := isLastAdmin(*firstAccount)
		assert.NoError(t, err)
		assert.False(t, last)
	}

	t.Log("Other admins can still be demoted and deleted.")
	assert.Equal(t, http.StatusOK, call(t, h.UpdateAccount, types.UpdateAccountRequest{Account: types.Account{Name: "Second", Email: "second@test.com", Type: "user"}}, first.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.DeleteAccount, types.DeleteAccountRequest{Email: "second@test.com"}, first.Token).Code)
}

func TestEmailsAreOneAccountWhateverTheCase(t *testing.T) {
	h := setupTests(t)
	admin := login(t, h, adminEmail, "password")
	user := login(t, h, userEmail, "password")

	t.Log("An email that's taken in any case can't be added or moved to.")
	taken := types.AddAccountRequest{Account: types.Account{Name: "Copy", Email: strings.ToUpper(userEmail), Type: "user"}, Password: "password"}
	assert.Equal(t, http.StatusConflict, call(t, h.AddAccount, taken, admin.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.AddAccount, types.AddAccountRequest{Account: types.Account{Name: "Other", Email: "other@test.com", Type: "user"}, Password: "password"}, admin.Token).Code)
	assert.Equal(t, http.StatusConflict, call(t, h.ChangeEmail, types.ChangeEmailRequest{OldEmail: "other@test.com", NewEmail: strings.ToUpper(userEmail)}, admin.Token).Code)

	t.Log("The owner is the owner whatever case they send.")
	own := strings.ToUpper(userEmail)
	assert.Equal(t, http.StatusOK, call(t, h.GetAccount, types.GetAccountRequest{Email: &own}, user.Token).Code)

	t.Log("A deleted account's email can be used again.")
	assert.Equal(t, http.StatusOK, call(t, h.DeleteAccount, types.DeleteAccountRequest{Email: "other@test.com"}, admin.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.AddAccount, types.AddAccountRequest{Account: types.Account{Name: "Other", Email: "other@test.com", Type: "user"}, Password: "password"}, admin.Token).Code)
}

func TestAdminOnly(t *testing.T) {
	h := setupTests(t)
	user := login(t, h, userEmail, "password")
	admin := login(t, h, adminEmail, "password")

	assert.Equal(t, http.StatusUnauthorized, call(t, h.GetAccounts, nil, user.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.GetAccounts, nil, admin.Token).Code)
	other := adminEmail
	assert.Equal(t, http.StatusUnauthorized, call(t, h.GetAccount, types.GetAccountRequest{Email: &other}, user.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.GetAccount, types.GetAccountRequest{}, user.Token).Code, "own account")

	newAccount := types.AddAccountRequest{
		Account:  types.Account{Name: "New", Email: "new@test.com", Type: "user", Access: map[string]string{"remote": "free"}},
		Password: "new password",
	}
	assert.Equal(t, http.StatusUnauthorized, call(t, h.AddAccount, newAccount, user.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.AddAccount, newAccount, admin.Token).Code)

	access := types.SetAccessRequest{Email: userEmail, Service: "remote", Type: "paid"}
	assert.Equal(t, http.StatusUnauthorized, call(t, h.SetAccess, access, user.Token).Code)
	assert.Equal(t, http.StatusBadRequest, call(t, h.SetAccess, types.SetAccessRequest{Email: userEmail, Service: "remote", Type: "registration"}, admin.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.SetAccess, access, admin.Token).Code)
	assert.Equal(t, http.StatusOK, verify(t, h, user.Token, "remote").Code, "access changes show at once")
	assert.Equal(t, http.StatusOK, call(t, h.SetAccess, types.SetAccessRequest{Email: userEmail, Service: "remote"}, admin.Token).Code)
	assert.Equal(t, http.StatusForbidden, verify(t, h, user.Token, "remote").Code)

	t.Log("A user can't make themselves an admin.")
	update := types.UpdateAccountRequest{Account: types.Account{Name: "Renamed", Email: userEmail, Type: "admin"}}
	assert.Equal(t, http.StatusOK, call(t, h.UpdateAccount, update, user.Token).Code)
	account, err := database.GetAccount(userEmail)
	if assert.NoError(t, err) {
		assert.Equal(t, "Renamed", account.Name)
		assert.Equal(t, "user", account.Type)
	}

	t.Log("An admin changing a password logs the account out.")
	assert.Equal(t, http.StatusOK, call(t, h.ChangePassword, types.ChangePasswordRequest{Email: userEmail, NewPassword: "another password"}, admin.Token).Code)
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, user.Token, "results").Code)
	login(t, h, userEmail, "another password")
}

func TestChangeOwnPassword(t *testing.T) {
	h := setupTests(t)
	first := login(t, h, userEmail, "password")
	second := login(t, h, userEmail, "password")
	assert.Equal(t, http.StatusUnauthorized, call(t, h.ChangePassword, types.ChangePasswordRequest{OldPassword: "wrong", NewPassword: "new password"}, first.Token).Code)
	assert.Equal(t, http.StatusOK, call(t, h.ChangePassword, types.ChangePasswordRequest{OldPassword: "password", NewPassword: "new password"}, first.Token).Code)
	assert.Equal(t, http.StatusOK, verify(t, h, first.Token, "results").Code, "device that changed it stays logged in")
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, second.Token, "results").Code, "other devices are logged out")
}

func TestDeletedAccountToken(t *testing.T) {
	h := setupTests(t)
	user := login(t, h, userEmail, "password")
	assert.Equal(t, http.StatusOK, call(t, h.DeleteAccount, types.DeleteAccountRequest{Email: userEmail}, user.Token).Code)
	assert.Equal(t, http.StatusUnauthorized, verify(t, h, user.Token, "results").Code)
}

func TestInternalKey(t *testing.T) {
	h := setupTests(t)
	e := echo.New()
	h.BindInternal(e.Group(""))
	send := func(key string) int {
		request := httptest.NewRequest(http.MethodGet, "/accounts", nil)
		if key != "" {
			request.Header.Set(InternalKeyHeader, key)
		}
		response := httptest.NewRecorder()
		e.ServeHTTP(response, request)
		return response.Code
	}
	assert.Equal(t, http.StatusUnauthorized, send(""))
	assert.Equal(t, http.StatusUnauthorized, send("wrong key"))
	assert.Equal(t, http.StatusOK, send(testInternalKey))

	t.Log("Looking an account up.")
	email := userEmail
	response := call(t, h.InternalGetAccount, types.InternalAccountRequest{Email: &email}, "")
	if assert.Equal(t, http.StatusOK, response.Code) {
		var got types.GetAccountResponse
		assert.NoError(t, json.Unmarshal(response.Body.Bytes(), &got))
		assert.Equal(t, "paid", got.Account.Access["results"])
		id := got.Account.Identifier
		assert.Equal(t, http.StatusOK, call(t, h.InternalGetAccount, types.InternalAccountRequest{Identifier: &id}, "").Code)
	}
	missing := "missing@test.com"
	assert.Equal(t, http.StatusNotFound, call(t, h.InternalGetAccount, types.InternalAccountRequest{Email: &missing}, "").Code)
	assert.Equal(t, http.StatusBadRequest, call(t, h.InternalGetAccount, types.InternalAccountRequest{}, "").Code)
	assert.Equal(t, http.StatusOK, call(t, h.PublicKey, nil, "").Code)

	t.Log("Adding an account for one API.")
	add := types.InternalAddAccountRequest{Name: "Linked", Email: "linked@test.com", Password: "password", Service: "results", Type: "registration"}
	response = call(t, h.InternalAddAccount, add, "")
	if assert.Equal(t, http.StatusOK, response.Code) {
		var got types.GetAccountResponse
		assert.NoError(t, json.Unmarshal(response.Body.Bytes(), &got))
		assert.Equal(t, "user", got.Account.Type)
		assert.Equal(t, map[string]string{"results": "registration"}, got.Account.Access)
	}
	login(t, h, "linked@test.com", "password")
	assert.Equal(t, http.StatusConflict, call(t, h.InternalAddAccount, add, "").Code, "already there")
	admin := add
	admin.Email = "admin2@test.com"
	admin.Type = "admin"
	assert.Equal(t, http.StatusBadRequest, call(t, h.InternalAddAccount, admin, "").Code, "no admins")
	short := add
	short.Email = "short@test.com"
	short.Password = "short"
	assert.Equal(t, http.StatusBadRequest, call(t, h.InternalAddAccount, short, "").Code)
	unknown := add
	unknown.Email = "unknown@test.com"
	unknown.Service = "nothing"
	assert.Equal(t, http.StatusBadRequest, call(t, h.InternalAddAccount, unknown, "").Code)
}

func TestInternalKeyCheck(t *testing.T) {
	h := setupTests(t)
	tokens := login(t, h, userEmail, "password")
	checked := InternalKeyCheck(h.Verify)
	for _, key := range []string{"", "wrong-internal-key-12345", testInternalKey + "x"} {
		request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"token":"`+tokens.Token+`","service":"results"}`))
		request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
		request.Header.Set(InternalKeyHeader, key)
		response := httptest.NewRecorder()
		assert.NoError(t, checked(echo.New().NewContext(request, response)))
		assert.Equal(t, http.StatusUnauthorized, response.Code)
		assert.Contains(t, response.Body.String(), InternalKeyMessage, "so the other APIs can tell it from a bad token")
	}
	request := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"token":"`+tokens.Token+`","service":"results"}`))
	request.Header.Set(echo.HeaderContentType, echo.MIMEApplicationJSON)
	request.Header.Set(InternalKeyHeader, testInternalKey)
	response := httptest.NewRecorder()
	assert.NoError(t, checked(echo.New().NewContext(request, response)))
	assert.Equal(t, http.StatusOK, response.Code)
}

func TestInternalGetInactiveAccounts(t *testing.T) {
	h := setupTests(t)
	admin := login(t, h, adminEmail, "password")
	inactive := func(service string) []int64 {
		response := call(t, h.InternalGetInactiveAccounts, types.InactiveAccountsRequest{Service: service}, "")
		if !assert.Equal(t, http.StatusOK, response.Code) {
			t.FailNow()
		}
		var resp types.InactiveAccountsResponse
		assert.NoError(t, json.Unmarshal(response.Body.Bytes(), &resp))
		assert.NotNil(t, resp.Accounts, "an empty list, not null")
		return resp.Accounts
	}
	user, err := database.GetAccount(userEmail)
	if !assert.NoError(t, err) || !assert.NotNil(t, user) {
		t.FailNow()
	}
	remoteOnly, err := database.AddAccount(types.Account{
		Name:     "Remote Only",
		Email:    "remoteonly@test.com",
		Type:     "user",
		Password: testHash,
		Access:   map[string]string{"remote": "free"},
	})
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	adminAccount, err := database.GetAccount(adminEmail)
	if !assert.NoError(t, err) || !assert.NotNil(t, adminAccount) {
		t.FailNow()
	}

	t.Log("An account that can't use an API is inactive there, and admins can use every API.")
	assert.Equal(t, []int64{remoteOnly.Identifier}, inactive("results"))
	assert.Equal(t, []int64{user.Identifier}, inactive("remote"))

	t.Log("Running out of password attempts doesn't make an account inactive.")
	for i := 0; i < 5; i++ {
		call(t, h.Login, types.LoginRequest{Email: userEmail, Password: "wrong password"}, "")
	}
	locked, err := database.GetAccount(userEmail)
	if assert.NoError(t, err) && assert.NotNil(t, locked) {
		assert.True(t, locked.Locked)
	}
	assert.NotContains(t, inactive("results"), user.Identifier)

	t.Log("An admin lock makes it inactive until it's unlocked.")
	assert.Equal(t, http.StatusOK, call(t, h.Lock, types.DeleteAccountRequest{Email: userEmail}, admin.Token).Code)
	assert.Contains(t, inactive("results"), user.Identifier)
	assert.Equal(t, http.StatusOK, call(t, h.Unlock, types.DeleteAccountRequest{Email: userEmail}, admin.Token).Code)
	assert.NotContains(t, inactive("results"), user.Identifier)

	t.Log("A deleted account stays inactive.")
	assert.NoError(t, database.DeleteAccount(user.Identifier))
	assert.ElementsMatch(t, []int64{user.Identifier, remoteOnly.Identifier}, inactive("results"))
	assert.NotContains(t, inactive("results"), adminAccount.Identifier)

	assert.Equal(t, http.StatusBadRequest, call(t, h.InternalGetInactiveAccounts, types.InactiveAccountsRequest{Service: "nothing"}, "").Code)
	assert.Equal(t, http.StatusBadRequest, call(t, h.InternalGetInactiveAccounts, types.InactiveAccountsRequest{}, "").Code)
}
