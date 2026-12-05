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

package postgres

import (
	"chronokeep/accounts/auth"
	"chronokeep/accounts/database"
	"chronokeep/accounts/types"
	"chronokeep/accounts/util"
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// testHash is hashed once; bcrypt at cost 14 is too slow to do for every account.
var testHash, _ = auth.HashPassword("password")

const (
	dbName     = "accounts_test"
	dbHost     = "database.lan"
	dbUser     = "accounts_test"
	dbPassword = "accounts_test"
	dbPort     = 5432
	dbDriver   = "postgres"
)

func testConfig() *util.Config {
	return &util.Config{
		DBName:      dbName,
		DBHost:      dbHost,
		DBPort:      dbPort,
		DBUser:      dbUser,
		DBPassword:  dbPassword,
		DBDriver:    dbDriver,
		Development: true,
	}
}

// emptyDatabase connects to the test database and drops anything an earlier run left behind.
func emptyDatabase(t *testing.T) *Postgres {
	o := &Postgres{}
	if _, err := o.GetDatabase(testConfig()); err != nil {
		t.Fatalf("Error connecting to database: %v", err)
	}
	o.dropTables()
	t.Cleanup(func() {
		// Every query and transaction should have handed its connection back by now. One that
		// didn't would be lost to the pool for good outside of tests.
		inUse := int(o.db.Stat().AcquiredConns())
		for wait := 0; inUse > 0 && wait < 20; wait++ {
			time.Sleep(50 * time.Millisecond)
			inUse = int(o.db.Stat().AcquiredConns())
		}
		if inUse > 0 {
			t.Fatalf("%d database connections were never released.", inUse)
		}
		if err := o.dropTables(); err != nil {
			t.Errorf("Error deleting tables: %v", err)
		}
		o.Close()
	})
	return o
}

func setupTest(t *testing.T) (*Postgres, *util.Config) {
	config := testConfig()
	config.AdminEmail = "admin@test.com"
	config.AdminName = "Admin"
	config.AdminPass = "password"
	o := emptyDatabase(t)
	if err := o.Setup(config); err != nil {
		t.Fatalf("Error setting up database: %v", err)
	}
	return o, config
}

func TestSetup(t *testing.T) {
	o, config := setupTest(t)
	assert.Equal(t, database.CurrentVersion, o.checkVersion())
	accounts, err := o.GetAccounts()
	assert.NoError(t, err)
	if assert.Len(t, accounts, 1) {
		assert.Equal(t, config.AdminEmail, accounts[0].Email)
		assert.Equal(t, "admin", accounts[0].Type)
	}
	// Setting up again doesn't add another admin.
	assert.NoError(t, o.Setup(config))
	accounts, err = o.GetAccounts()
	assert.NoError(t, err)
	assert.Len(t, accounts, 1)
}

func TestAccountsAndAccess(t *testing.T) {
	o, _ := setupTest(t)
	_, err := o.AddAccount(types.Account{Name: "Plain", Email: "plain@test.com", Type: "user", Password: "password"})
	assert.Error(t, err, "password not hashed")
	added, err := o.AddAccount(types.Account{
		Name:     "Runner",
		Email:    "runner@test.com",
		Type:     "user",
		Password: testHash,
		Access:   map[string]string{"results": "paid"},
	})
	if !assert.NoError(t, err) {
		return
	}
	assert.Equal(t, "paid", added.Access["results"])
	account, err := o.GetAccount("runner@test.com")
	if assert.NoError(t, err) && assert.NotNil(t, account) {
		assert.Equal(t, added.Identifier, account.Identifier)
		assert.Equal(t, map[string]string{"results": "paid"}, account.Access)
	}
	assert.NoError(t, o.SetAccess(added.Identifier, "remote", "free"))
	assert.NoError(t, o.SetAccess(added.Identifier, "results", "registration"))
	account, err = o.GetAccountByID(added.Identifier)
	if assert.NoError(t, err) && assert.NotNil(t, account) {
		assert.Equal(t, map[string]string{"results": "registration", "remote": "free"}, account.Access)
	}
	assert.NoError(t, o.SetAccess(added.Identifier, "remote", ""))
	accounts, err := o.GetAccounts()
	assert.NoError(t, err)
	if assert.Len(t, accounts, 2) {
		assert.Equal(t, map[string]string{"results": "registration"}, accounts[1].Access)
		assert.Empty(t, accounts[0].Access)
	}
	assert.NoError(t, o.UpdateAccount(types.Account{Name: "Renamed", Email: "runner@test.com", Type: "admin"}))
	assert.NoError(t, o.ChangeEmail("runner@test.com", "new@test.com"))
	account, err = o.GetAccount("new@test.com")
	if assert.NoError(t, err) && assert.NotNil(t, account) {
		assert.Equal(t, "Renamed", account.Name)
		assert.Equal(t, "admin", account.Type)
	}
	deleted, err := o.GetDeletedAccountIDs()
	if assert.NoError(t, err) {
		assert.NotNil(t, deleted)
		assert.Empty(t, deleted)
	}
	assert.NoError(t, o.DeleteAccount(added.Identifier))
	account, err = o.GetAccount("new@test.com")
	assert.NoError(t, err)
	assert.Nil(t, account)
	deleted, err = o.GetDeletedAccountIDs()
	if assert.NoError(t, err) {
		assert.Equal(t, []int64{added.Identifier}, deleted)
	}
}

func TestSessions(t *testing.T) {
	o, config := setupTest(t)
	admin, err := o.GetAccount(config.AdminEmail)
	if !assert.NoError(t, err) || !assert.NotNil(t, admin) {
		return
	}
	future := time.Now().Add(time.Hour).Unix()
	assert.NoError(t, o.AddSession(types.Session{Identifier: "one", AccountIdentifier: admin.Identifier, RefreshHash: "hash-one", ExpiresAt: future}))
	assert.NoError(t, o.AddSession(types.Session{Identifier: "two", AccountIdentifier: admin.Identifier, RefreshHash: "hash-two", ExpiresAt: future}))
	assert.NoError(t, o.AddSession(types.Session{Identifier: "old", AccountIdentifier: admin.Identifier, RefreshHash: "hash-old", ExpiresAt: time.Now().Add(-time.Hour).Unix()}))
	assert.Error(t, o.AddSession(types.Session{Identifier: "dup", AccountIdentifier: admin.Identifier, RefreshHash: "hash-one", ExpiresAt: future}), "refresh hashes are unique")

	session, err := o.GetSession("one")
	if assert.NoError(t, err) && assert.NotNil(t, session) {
		assert.Equal(t, "hash-one", session.RefreshHash)
	}
	session, err = o.GetSession("old")
	assert.NoError(t, err)
	assert.Nil(t, session, "expired sessions aren't found")
	session, err = o.GetSessionByRefresh("hash-two")
	if assert.NoError(t, err) && assert.NotNil(t, session) {
		assert.Equal(t, "two", session.Identifier)
	}

	session.RefreshHash = "hash-three"
	assert.NoError(t, o.UpdateSession(*session, "hash-two"))
	session.RefreshHash = "hash-four"
	assert.ErrorIs(t, o.UpdateSession(*session, "hash-two"), database.ErrSessionChanged, "a used refresh token can't be used again")
	session, err = o.GetSessionByRefresh("hash-two")
	assert.NoError(t, err)
	assert.Nil(t, session, "old refresh hash no longer works")
	assert.ErrorIs(t, o.UpdateSession(types.Session{Identifier: "missing", RefreshHash: "x", ExpiresAt: future}, "y"), database.ErrSessionChanged)

	assert.NoError(t, o.DeleteExpiredSessions())
	assert.NoError(t, o.DeleteAccountSessions(admin.Identifier, "one"))
	session, err = o.GetSession("two")
	assert.NoError(t, err)
	assert.Nil(t, session)
	session, err = o.GetSession("one")
	assert.NoError(t, err)
	assert.NotNil(t, session, "kept session")
	assert.NoError(t, o.DeleteSession("one"))
	session, err = o.GetSession("one")
	assert.NoError(t, err)
	assert.Nil(t, session)
}

func TestWrongPasswordLockKeepsSessions(t *testing.T) {
	o, config := setupTest(t)
	admin, err := o.GetAccount(config.AdminEmail)
	if !assert.NoError(t, err) || !assert.NotNil(t, admin) {
		return
	}
	assert.NoError(t, o.AddSession(types.Session{Identifier: "one", AccountIdentifier: admin.Identifier, RefreshHash: "hash-one", ExpiresAt: time.Now().Add(time.Hour).Unix()}))
	for i := 0; i < database.MaxLoginAttempts; i++ {
		assert.NoError(t, o.InvalidPassword(*admin))
	}
	session, err := o.GetSession("one")
	assert.NoError(t, err)
	assert.NotNil(t, session, "not locked yet")
	assert.NoError(t, o.InvalidPassword(*admin))
	admin, err = o.GetAccount(config.AdminEmail)
	if assert.NoError(t, err) && assert.NotNil(t, admin) {
		assert.True(t, admin.Locked)
	}
	session, err = o.GetSession("one")
	assert.NoError(t, err)
	assert.NotNil(t, session, "a lock from wrong passwords doesn't log anyone out")
	assert.Error(t, o.ValidPassword(*admin), "locked")
	assert.NoError(t, o.UnlockAccount(*admin))
	assert.NoError(t, o.ValidPassword(*admin))
}

func TestLockAccount(t *testing.T) {
	o, config := setupTest(t)
	admin, err := o.GetAccount(config.AdminEmail)
	if !assert.NoError(t, err) || !assert.NotNil(t, admin) {
		return
	}
	assert.NoError(t, o.AddSession(types.Session{Identifier: "one", AccountIdentifier: admin.Identifier, RefreshHash: "hash-one", ExpiresAt: time.Now().Add(time.Hour).Unix()}))
	assert.NoError(t, o.LockAccount(*admin))
	session, err := o.GetSession("one")
	assert.NoError(t, err)
	assert.Nil(t, session, "locking logs out")
	admin, err = o.GetAccount(config.AdminEmail)
	if !assert.NoError(t, err) || !assert.NotNil(t, admin) {
		return
	}
	assert.True(t, admin.Locked)
	assert.Equal(t, database.LockedForever, admin.LockedUntil)
	assert.Error(t, o.ValidPassword(*admin), "locked")
	assert.NoError(t, o.UnlockAccount(*admin))
	admin, err = o.GetAccount(config.AdminEmail)
	if assert.NoError(t, err) && assert.NotNil(t, admin) {
		assert.False(t, admin.Locked)
	}
	assert.Error(t, o.LockAccount(types.Account{Email: "nobody@test.com"}))
}

func TestSetupWithoutAdmin(t *testing.T) {
	t.Log("An empty database needs the ADMIN_* settings to make the first admin.")
	o := emptyDatabase(t)
	assert.Error(t, o.Setup(testConfig()))
	assert.NoError(t, o.dropTables())

	t.Log("An import brings its own admins, so it doesn't.")
	config := testConfig()
	config.Importing = true
	if assert.NoError(t, o.Setup(config)) {
		accounts, err := o.GetAccounts()
		assert.NoError(t, err)
		assert.Empty(t, accounts)
	}
}

func TestEmailsIgnoreCaseAndCanBeUsedAgain(t *testing.T) {
	o, _ := setupTest(t)
	added, err := o.AddAccount(types.Account{Name: "Runner", Email: "Runner@test.com", Type: "user", Password: testHash})
	if !assert.NoError(t, err) {
		return
	}
	// Any case finds the account, and changes it.
	found, err := o.GetAccount("runner@TEST.com")
	if assert.NoError(t, err) && assert.NotNil(t, found) {
		assert.Equal(t, added.Identifier, found.Identifier)
	}
	assert.NoError(t, o.ChangePassword("RUNNER@test.com", testHash))
	// The same email in another case is the same email.
	_, err = o.AddAccount(types.Account{Name: "Copy", Email: "runner@test.com", Type: "user", Password: testHash})
	assert.Error(t, err)
	// Once the account is deleted its email can be used again, and changes only reach the new one.
	assert.NoError(t, o.DeleteAccount(added.Identifier))
	again, err := o.AddAccount(types.Account{Name: "Again", Email: "runner@test.com", Type: "user", Password: testHash})
	if !assert.NoError(t, err) {
		return
	}
	assert.NotEqual(t, added.Identifier, again.Identifier)
	assert.NoError(t, o.ChangePassword("runner@test.com", testHash))
	assert.NoError(t, o.LockAccount(*again))
	found, err = o.GetAccount("runner@test.com")
	if assert.NoError(t, err) && assert.NotNil(t, found) {
		assert.Equal(t, again.Identifier, found.Identifier)
		assert.True(t, found.Locked)
	}
}

func TestUpdateFromVersionOne(t *testing.T) {
	o, config := setupTest(t)
	// Put the account table back the way version 1 made it.
	queries := []string{
		"DROP INDEX account_email_live;",
		"ALTER TABLE account ADD CONSTRAINT account_account_email_key UNIQUE (account_email);",
		"UPDATE settings SET value='1' WHERE name='version';",
	}
	for _, query := range queries {
		_, err := o.db.Exec(context.Background(), query)
		if !assert.NoError(t, err, query) {
			return
		}
	}
	added, err := o.AddAccount(types.Account{Name: "Runner", Email: "runner@test.com", Type: "user", Password: testHash})
	if !assert.NoError(t, err) {
		return
	}
	assert.NoError(t, o.DeleteAccount(added.Identifier))
	_, err = o.AddAccount(types.Account{Name: "Again", Email: "runner@test.com", Type: "user", Password: testHash})
	assert.Error(t, err, "version 1 doesn't let a deleted email be used again")
	assert.NoError(t, o.Setup(config))
	assert.Equal(t, database.CurrentVersion, o.checkVersion())
	_, err = o.AddAccount(types.Account{Name: "Again", Email: "runner@test.com", Type: "user", Password: testHash})
	assert.NoError(t, err)
	accounts, err := o.GetAccounts()
	assert.NoError(t, err)
	assert.Len(t, accounts, 2)
}
