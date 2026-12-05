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

package sqlite

import (
	"chronokeep/accounts/auth"
	"chronokeep/accounts/database"
	"chronokeep/accounts/types"
	"chronokeep/accounts/util"

	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/go-playground/validator/v10"
	_ "github.com/mattn/go-sqlite3"
	log "github.com/sirupsen/logrus"
)

type SQLite struct {
	db       *sql.DB
	config   *util.Config
	validate *validator.Validate
}

// GetDatabase Used to get a database with given configuration information.
func (s *SQLite) GetDatabase(inCfg *util.Config) (*sql.DB, error) {
	if s.db != nil {
		return s.db, nil
	}
	if inCfg == nil {
		return nil, fmt.Errorf("no valid config supplied")
	}

	s.config = inCfg

	dbCon, err := sql.Open("sqlite3", inCfg.DBName+"?parseTime=true&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("unable to open database connection: %v", err)
	}

	s.db = dbCon
	return s.db, nil
}

// GetDB Used as a general way to get a database.
func (s *SQLite) GetDB() (*sql.DB, error) {
	if s.db != nil {
		return s.db, nil
	}
	if s.config != nil {
		return s.GetDatabase(s.config)
	}
	return nil, errors.New("config file not established")
}

// Setup Automatically creates and updates tables for all of our information.
func (s *SQLite) Setup(config *util.Config) error {
	if config == nil {
		return fmt.Errorf("no valid config supplied")
	}
	// Set up Validator.
	s.validate = validator.New()
	log.Info("Setting up database.")
	// Connect to DB with database name.
	_, err := s.GetDatabase(config)
	if err != nil {
		return fmt.Errorf("error connecting to database: %v", err)
	}

	// Check our database version.
	dbVersion := s.checkVersion()

	// Error checking version, most likely means tables are not created.
	if dbVersion < 1 {
		err = s.createTables()
		if err != nil {
			return err
		}
		// Otherwise check if our database is out of date and update if necessary.
	} else if dbVersion < database.CurrentVersion {
		log.Info(fmt.Sprintf("Updating database from version %v to %v", dbVersion, database.CurrentVersion))
		err = s.updateTables(dbVersion, database.CurrentVersion)
		if err != nil {
			return err
		}
	}

	// Check if there's an account created.
	accounts, err := s.GetAccounts()
	if err != nil {
		return fmt.Errorf("error checking for account: %v", err)
	}
	// An import brings its own admins, so there's no need for one from ADMIN_* first.
	if len(accounts) < 1 && !config.Importing {
		log.Info("Creating admin user.")
		if config.AdminName == "" || config.AdminEmail == "" || config.AdminPass == "" {
			return errors.New("admin account doesn't exist and proper credentions have not been supplied")
		}
		acc := types.Account{
			Name:     config.AdminName,
			Email:    config.AdminEmail,
			Password: config.AdminPass,
			Type:     "admin",
		}
		err = s.validate.Struct(acc)
		if err != nil {
			return fmt.Errorf("error validating base admin account on setup: %v", err)
		}
		acc.Password, err = auth.HashPassword(config.AdminPass)
		if err != nil {
			return fmt.Errorf("error hashing admin account password on setup: %v", err)
		}
		_, err = s.AddAccount(acc)
		if err != nil {
			return fmt.Errorf("error adding admin account on setup: %v", err)
		}
	}
	return nil
}

func (s *SQLite) dropTables() error {
	db, err := s.GetDatabase(s.config)
	if err != nil {
		return fmt.Errorf("error connecting to database to drop tables: %v", err)
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"DROP TABLE session; DROP TABLE account_access; DROP TABLE account; DROP TABLE settings;",
	)
	if err != nil {
		return fmt.Errorf("error dropping tables: %v", err)
	}
	return nil
}

func (s *SQLite) SetSetting(name, value string) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"INSERT INTO settings(name, value) VALUES ($1, $2) ON CONFLICT (name) DO UPDATE SET value=$2;",
		name,
		value,
	)
	if err != nil {
		return fmt.Errorf("error setting settings value: %v", err)
	}
	return nil
}

type myQuery struct {
	name  string
	query string
}

func (s *SQLite) createTables() error {
	log.Info("Creating database tables.")
	queries := []myQuery{
		// SETTINGS TABLE
		{
			name: "SettingsTable",
			query: "CREATE TABLE IF NOT EXISTS settings(" +
				"name VARCHAR(200) NOT NULL, " +
				"value VARCHAR(200) NOT NULL, " +
				"UNIQUE (name));",
		},
		// ACCOUNT TABLE
		{
			name: "AccountTable",
			query: "CREATE TABLE IF NOT EXISTS account(" +
				"account_id INTEGER PRIMARY KEY AUTOINCREMENT, " +
				"account_name VARCHAR(100) NOT NULL, " +
				"account_email VARCHAR(100) NOT NULL, " +
				"account_password VARCHAR(300) NOT NULL, " +
				"account_type VARCHAR(20) NOT NULL, " +
				"account_wrong_pass INT NOT NULL DEFAULT 0, " +
				"account_locked BOOL DEFAULT FALSE, " +
				"account_locked_until INTEGER NOT NULL DEFAULT 0, " +
				"account_lockouts INT NOT NULL DEFAULT 0, " +
				"account_created_at DATETIME DEFAULT CURRENT_TIMESTAMP, " +
				"account_updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, " +
				"account_deleted BOOL DEFAULT FALSE" +
				");",
		},
		// ACCOUNT EMAIL INDEX - an email can only be on one account that hasn't been deleted, whatever
		// its case, so a deleted account's email can be used again
		{
			name:  "AccountEmailIndex",
			query: accountEmailIndex,
		},
		// ACCESS TABLE - the account type for each API an account can use
		{
			name: "AccessTable",
			query: "CREATE TABLE IF NOT EXISTS account_access(" +
				"account_id INTEGER NOT NULL, " +
				"access_service VARCHAR(50) NOT NULL, " +
				"access_type VARCHAR(20) NOT NULL, " +
				"UNIQUE(account_id, access_service), " +
				"FOREIGN KEY (account_id) REFERENCES account(account_id)" +
				");",
		},
		// SESSION TABLE - one row for each login on a device
		{
			name: "SessionTable",
			query: "CREATE TABLE IF NOT EXISTS session(" +
				"session_id VARCHAR(64) NOT NULL PRIMARY KEY, " +
				"account_id INTEGER NOT NULL, " +
				"session_refresh_hash VARCHAR(64) NOT NULL, " +
				"session_expires_at INTEGER NOT NULL, " +
				"session_created_at DATETIME DEFAULT CURRENT_TIMESTAMP, " +
				"UNIQUE(session_refresh_hash), " +
				"FOREIGN KEY (account_id) REFERENCES account(account_id)" +
				");",
		},
	}

	if s.db == nil {
		return fmt.Errorf("database not setup")
	}

	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()

	for _, single := range queries {
		log.Info(fmt.Sprintf("Executing query for: %s", single.name))
		_, err := s.db.ExecContext(ctx, single.query)
		if err != nil {
			return fmt.Errorf("error executing %s query: %v", single.name, err)
		}
	}

	err := s.SetSetting("version", strconv.Itoa(database.CurrentVersion))
	if err != nil {
		return err
	}

	return nil
}

func (s *SQLite) checkVersion() int {
	log.Info("Checking database version.")
	if s.db == nil {
		return -1
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	var name string
	var version string
	err := s.db.QueryRowContext(
		ctx,
		"SELECT name, value FROM settings WHERE name='version';",
	).Scan(&name, &version)
	if err != nil {
		return -1
	}
	v, err := strconv.Atoi(version)
	if err != nil {
		return -1
	}
	return v
}

// accountEmailIndex keeps an email to one account that hasn't been deleted, ignoring case.
const accountEmailIndex = "CREATE UNIQUE INDEX IF NOT EXISTS account_email_live ON account (LOWER(account_email)) " +
	"WHERE account_deleted=FALSE;"

// updateTables moves the tables from one version to another.
//
// Version 2 lets a deleted account's email be used again, and stops two accounts having emails that
// only differ by case. SQLite can't drop a table's UNIQUE constraint, so the account table is copied
// to a new one without it.
func (s *SQLite) updateTables(oldVersion, newVersion int) error {
	if s.db == nil {
		return fmt.Errorf("database not set up")
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("unable to start transaction: %v", err)
	}
	if oldVersion < 2 {
		queries := []myQuery{
			{
				name: "NewAccountTable",
				query: "CREATE TABLE account_new(" +
					"account_id INTEGER PRIMARY KEY AUTOINCREMENT, " +
					"account_name VARCHAR(100) NOT NULL, " +
					"account_email VARCHAR(100) NOT NULL, " +
					"account_password VARCHAR(300) NOT NULL, " +
					"account_type VARCHAR(20) NOT NULL, " +
					"account_wrong_pass INT NOT NULL DEFAULT 0, " +
					"account_locked BOOL DEFAULT FALSE, " +
					"account_locked_until INTEGER NOT NULL DEFAULT 0, " +
					"account_lockouts INT NOT NULL DEFAULT 0, " +
					"account_created_at DATETIME DEFAULT CURRENT_TIMESTAMP, " +
					"account_updated_at DATETIME DEFAULT CURRENT_TIMESTAMP, " +
					"account_deleted BOOL DEFAULT FALSE" +
					");",
			},
			{
				name:  "CopyAccounts",
				query: "INSERT INTO account_new SELECT * FROM account;",
			},
			{
				name:  "DropOldAccountTable",
				query: "DROP TABLE account;",
			},
			{
				name:  "RenameAccountTable",
				query: "ALTER TABLE account_new RENAME TO account;",
			},
			{
				name:  "AccountEmailIndex",
				query: accountEmailIndex,
			},
		}
		for _, single := range queries {
			_, err = tx.ExecContext(ctx, single.query)
			if err != nil {
				tx.Rollback()
				return fmt.Errorf("error executing %s query: %v", single.name, err)
			}
		}
	}
	_, err = tx.ExecContext(
		ctx,
		"UPDATE settings SET value=$1 WHERE name='version';",
		strconv.Itoa(newVersion),
	)
	if err != nil {
		tx.Rollback()
		return fmt.Errorf("error updating from version %d to %d: %v", oldVersion, newVersion, err)
	}
	err = tx.Commit()
	if err != nil {
		tx.Rollback()
		return fmt.Errorf("error committing transaction: %v", err)
	}
	return nil
}

func (s *SQLite) Close() {
	s.db.Close()
}
