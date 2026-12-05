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

package mysql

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
	_ "github.com/go-sql-driver/mysql"
	log "github.com/sirupsen/logrus"
)

type MySQL struct {
	db       *sql.DB
	config   *util.Config
	validate *validator.Validate
}

// GetDatabase Used to get a database with given configuration information.
func (m *MySQL) GetDatabase(inCfg *util.Config) (*sql.DB, error) {
	if m.db != nil {
		return m.db, nil
	}
	if inCfg == nil {
		return nil, fmt.Errorf("no valid config supplied")
	}

	m.config = inCfg
	// clientFoundRows makes an update count the rows it matched, not only the ones it changed, the
	// same as Postgres and SQLite, so saving something unchanged isn't taken as not finding it.
	conString := fmt.Sprintf(
		"%s:%s@tcp(%s:%d)/%s?parseTime=true&clientFoundRows=true",
		m.config.DBUser,
		m.config.DBPassword,
		m.config.DBHost,
		m.config.DBPort,
		m.config.DBName,
	)

	dbCon, err := sql.Open("mysql", conString)
	if err != nil {
		return nil, fmt.Errorf("unable to open database connection: %v", err)
	}
	dbCon.SetMaxIdleConns(database.MaxIdleConnections)
	dbCon.SetMaxOpenConns(database.MaxOpenConnections)
	dbCon.SetConnMaxLifetime(database.MaxConnectionLifetime)

	m.db = dbCon
	return m.db, nil
}

// GetDB Used as a general way to get a database.
func (m *MySQL) GetDB() (*sql.DB, error) {
	if m.db != nil {
		return m.db, nil
	}
	if m.config != nil {
		return m.GetDatabase(m.config)
	}
	return nil, errors.New("config file not established")
}

// Setup Automatically creates and updates tables for all of our information.
func (m *MySQL) Setup(config *util.Config) error {
	if config == nil {
		return fmt.Errorf("no valid config supplied")
	}
	// Set up Validator.
	m.validate = validator.New()
	log.Info("Setting up database.")
	// Connect to DB with database name.
	_, err := m.GetDatabase(config)
	if err != nil {
		return fmt.Errorf("error connecting to database: %v", err)
	}

	// Check our database version.
	dbVersion := m.checkVersion()

	// Error checking version, most likely means tables are not created.
	if dbVersion < 1 {
		err = m.createTables()
		if err != nil {
			return err
		}
		// Otherwise check if our database is out of date and update if necessary.
	} else if dbVersion < database.CurrentVersion {
		log.Info(fmt.Sprintf("Updating database from version %v to %v", dbVersion, database.CurrentVersion))
		err = m.updateTables(dbVersion, database.CurrentVersion)
		if err != nil {
			return err
		}
	}

	// Check if there's an account created.
	accounts, err := m.GetAccounts()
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
		err = m.validate.Struct(acc)
		if err != nil {
			return fmt.Errorf("error validating base admin account on setup: %v", err)
		}
		acc.Password, err = auth.HashPassword(config.AdminPass)
		if err != nil {
			return fmt.Errorf("error hashing admin account password on setup: %v", err)
		}
		_, err = m.AddAccount(acc)
		if err != nil {
			return fmt.Errorf("error adding admin account on setup: %v", err)
		}
	}
	return nil
}

func (m *MySQL) dropTables() error {
	db, err := m.GetDatabase(m.config)
	if err != nil {
		return fmt.Errorf("error connecting to database to drop tables: %v", err)
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"DROP TABLE session, account_access, account, settings;",
	)
	if err != nil {
		return fmt.Errorf("error dropping tables: %v", err)
	}
	return nil
}

func (m *MySQL) SetSetting(name, value string) error {
	db, err := m.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.ExecContext(
		ctx,
		"INSERT INTO settings(name, value) VALUES (?, ?) ON DUPLICATE KEY UPDATE value=?;",
		name,
		value,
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

func (m *MySQL) createTables() error {
	log.Info("Creating database tables.")
	queries := []myQuery{
		// SETTINGS TABLE
		{
			name: "SettingsTable",
			query: "CREATE TABLE IF NOT EXISTS settings(" +
				"name VARCHAR(200) NOT NULL, " +
				"value VARCHAR(200) NOT NULL, " +
				"UNIQUE (name)" +
				");",
		},
		// ACCOUNT TABLE - an email can only be on one account that hasn't been deleted, whatever
		// its case, so a deleted account's email can be used again. MySQL has no partial indexes,
		// so account_email_live holds the email of an account that hasn't been deleted, and is
		// NULL for one that has, which the unique index lets any number of accounts have.
		{
			name: "AccountTable",
			query: "CREATE TABLE IF NOT EXISTS account(" +
				"account_id BIGINT NOT NULL AUTO_INCREMENT, " +
				"account_name VARCHAR(100) NOT NULL, " +
				"account_email VARCHAR(100) NOT NULL, " +
				"account_password VARCHAR(300) NOT NULL, " +
				"account_type VARCHAR(20) NOT NULL, " +
				"account_wrong_pass INT NOT NULL DEFAULT 0, " +
				"account_locked BOOL DEFAULT FALSE, " +
				"account_locked_until BIGINT NOT NULL DEFAULT 0, " +
				"account_lockouts INT NOT NULL DEFAULT 0, " +
				"account_created_at DATETIME DEFAULT CURRENT_TIMESTAMP, " +
				"account_updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, " +
				"account_deleted BOOL DEFAULT FALSE, " +
				"account_email_live VARCHAR(100) AS (IF(account_deleted, NULL, LOWER(account_email))) STORED, " +
				"UNIQUE (account_email_live), " +
				"PRIMARY KEY (account_id)" +
				");",
		},
		// ACCESS TABLE - the account type for each API an account can use
		{
			name: "AccessTable",
			query: "CREATE TABLE IF NOT EXISTS account_access(" +
				"account_id BIGINT NOT NULL, " +
				"access_service VARCHAR(50) NOT NULL, " +
				"access_type VARCHAR(20) NOT NULL, " +
				"UNIQUE (account_id, access_service), " +
				"FOREIGN KEY (account_id) REFERENCES account(account_id)" +
				");",
		},
		// SESSION TABLE - one row for each login on a device
		{
			name: "SessionTable",
			query: "CREATE TABLE IF NOT EXISTS session(" +
				"session_id VARCHAR(64) NOT NULL, " +
				"account_id BIGINT NOT NULL, " +
				"session_refresh_hash VARCHAR(64) NOT NULL, " +
				"session_expires_at BIGINT NOT NULL, " +
				"session_created_at DATETIME DEFAULT CURRENT_TIMESTAMP, " +
				"UNIQUE (session_refresh_hash), " +
				"FOREIGN KEY (account_id) REFERENCES account(account_id), " +
				"PRIMARY KEY (session_id)" +
				");",
		},
	}

	if m.db == nil {
		return fmt.Errorf("database not setup")
	}

	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()

	for _, single := range queries {
		log.Info(fmt.Sprintf("Executing query for: %s", single.name))
		_, err := m.db.ExecContext(ctx, single.query)
		if err != nil {
			return fmt.Errorf("error executing %s query: %v", single.name, err)
		}
	}

	err := m.SetSetting("version", strconv.Itoa(database.CurrentVersion))
	if err != nil {
		return err
	}

	return nil
}

func (m *MySQL) checkVersion() int {
	log.Info("Checking database version.")
	if m.db == nil {
		return -1
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	var name string
	var version string
	err := m.db.QueryRowContext(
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

// updateTables moves the tables from one version to another. MySQL support started at version 2,
// so for now it only stores the new version.
func (m *MySQL) updateTables(oldVersion, newVersion int) error {
	if m.db == nil {
		return fmt.Errorf("database not set up")
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err := m.db.ExecContext(
		ctx,
		"UPDATE settings SET value=? WHERE name='version';",
		strconv.Itoa(newVersion),
	)
	if err != nil {
		return fmt.Errorf("error updating from version %d to %d: %v", oldVersion, newVersion, err)
	}
	return nil
}

func (m *MySQL) Close() {
	m.db.Close()
}
