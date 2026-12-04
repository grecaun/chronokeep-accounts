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

package importer

import (
	"chronokeep/accounts/auth"
	"chronokeep/accounts/database/sqlite"
	"chronokeep/accounts/util"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestImportAccount(t *testing.T) {
	target := &sqlite.SQLite{}
	err := target.Setup(&util.Config{
		DBName:     filepath.Join(t.TempDir(), "import_test.sqlite"),
		DBDriver:   "sqlite",
		AdminEmail: "setup@test.com",
		AdminName:  "Setup",
		AdminPass:  "password",
	})
	if !assert.NoError(t, err) {
		return
	}
	defer target.Close()
	resultsHash, _ := auth.HashPassword("results password")
	remoteHash, _ := auth.HashPassword("remote password")

	// Results is imported first, then remote, the same as Import does.
	for _, step := range []struct {
		account      sourceAccount
		service      string
		keepPassword bool
	}{
		{sourceAccount{"Both Results", "Both@test.com", resultsHash, "paid"}, "results", true},
		{sourceAccount{"Results Only", "results@test.com", resultsHash, "registration"}, "results", true},
		{sourceAccount{"Remote Admin", "setup@test.com", resultsHash, "admin"}, "results", true},
		{sourceAccount{"Both Remote", "both@test.com", remoteHash, "admin"}, "remote", false},
		{sourceAccount{"Remote Only", "remote@test.com", remoteHash, "free"}, "remote", false},
		{sourceAccount{"Bad Type", "bad@test.com", remoteHash, "registration"}, "remote", false},
	} {
		assert.NoError(t, importAccount(target, step.account, step.service, step.keepPassword), step.account.Email)
	}

	accounts, err := target.GetAccounts()
	assert.NoError(t, err)
	assert.Len(t, accounts, 4, "bad type is skipped, both is merged")

	both, err := target.GetAccount("Both@test.com")
	if assert.NoError(t, err) && assert.NotNil(t, both) {
		assert.Equal(t, "Both Results", both.Name, "results name wins")
		assert.NoError(t, auth.VerifyPassword(both.Password, "results password"), "results password wins")
		assert.Equal(t, "admin", both.Type, "admin on remote makes an admin")
		assert.Equal(t, map[string]string{"results": "paid", "remote": "admin"}, both.Access)
	}
	remote, err := target.GetAccount("remote@test.com")
	if assert.NoError(t, err) && assert.NotNil(t, remote) {
		assert.Equal(t, "user", remote.Type)
		assert.NoError(t, auth.VerifyPassword(remote.Password, "remote password"))
		assert.Equal(t, map[string]string{"remote": "free"}, remote.Access)
	}
	setup, err := target.GetAccount("setup@test.com")
	if assert.NoError(t, err) && assert.NotNil(t, setup) {
		assert.NoError(t, auth.VerifyPassword(setup.Password, "results password"), "setup admin takes the results password")
		assert.Equal(t, "admin", setup.Type)
	}

	// Running it again changes nothing.
	assert.NoError(t, importAccount(target, sourceAccount{"Both Remote", "both@test.com", remoteHash, "admin"}, "remote", false))
	accounts, err = target.GetAccounts()
	assert.NoError(t, err)
	assert.Len(t, accounts, 4)
}

func TestImportNeedsSource(t *testing.T) {
	assert.Error(t, Import(nil, "", ""))
}
