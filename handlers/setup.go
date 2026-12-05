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
	db "chronokeep/accounts/database"
	"chronokeep/accounts/database/mysql"
	"chronokeep/accounts/database/postgres"
	"chronokeep/accounts/database/sqlite"
	"chronokeep/accounts/importer"
	"chronokeep/accounts/util"
	"crypto/ed25519"
	"errors"
	"fmt"

	"github.com/go-playground/validator/v10"
	log "github.com/sirupsen/logrus"
)

var (
	database db.Database
	config   *util.Config
	// signingKey signs access tokens and publicKey checks them. Another API only ever needs the public key.
	signingKey ed25519.PrivateKey
	publicKey  ed25519.PublicKey
)

func Setup(inCfg *util.Config) error {
	config = inCfg
	key, err := auth.ParseSigningKey(config.SigningKey)
	if err != nil {
		return fmt.Errorf("error reading SIGNING_KEY: %v", err)
	}
	signingKey = key
	publicKey = key.Public().(ed25519.PublicKey)
	switch config.DBDriver {
	case "postgres":
		log.Info("Database set to Postgresql")
		database = &postgres.Postgres{}
		return database.Setup(config)
	case "mysql":
		log.Info("Database set to MySQL")
		database = &mysql.MySQL{}
		return database.Setup(config)
	case "sqlite":
		log.Info("Database set to SQLite")
		database = &sqlite.SQLite{}
		return database.Setup(config)
	default:
		return errors.New("unknown database driver specified")
	}
}

func Finalize() {
	database.Close()
}

// ClearExpiredSessions removes sessions whose refresh tokens have run out. It's run every so often
// so the session table doesn't keep every login forever.
func ClearExpiredSessions() {
	err := database.DeleteExpiredSessions()
	if err != nil {
		log.Errorf("error clearing expired sessions: %v", err)
	}
}

// ImportAccounts copies the accounts from the results and remote databases into this one.
func ImportAccounts() error {
	return importer.Import(database, config.ImportResultsDB, config.ImportRemoteDB)
}

func (h *Handler) Setup() {
	// Set up Validator.
	h.validate = validator.New()
}
