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
	"strconv"

	"errors"
	"fmt"
	"time"

	"github.com/go-playground/validator/v10"
	"github.com/jackc/pgx/v5/pgxpool"
	log "github.com/sirupsen/logrus"
)

type Postgres struct {
	db       *pgxpool.Pool
	config   *util.Config
	validate *validator.Validate
}

// GetDatabase Used to get a database with given configuration information.
func (p *Postgres) GetDatabase(inCfg *util.Config) (*pgxpool.Pool, error) {
	if p.db != nil {
		return p.db, nil
	}
	if inCfg == nil {
		return nil, fmt.Errorf("no valid config supplied")
	}

	p.config = inCfg
	conString := fmt.Sprintf(
		"%s://%s:%s@%s:%d/%s",
		p.config.DBDriver,
		p.config.DBUser,
		p.config.DBPassword,
		p.config.DBHost,
		p.config.DBPort,
		p.config.DBName,
	)

	if !inCfg.Development {
		conString = conString + "?sslmode=require"
	}

	dbCon, err := pgxpool.New(context.Background(), conString)
	if err != nil {
		return nil, fmt.Errorf("unable to open database connection: %v", err)
	}

	// pgxpool.New does not verify the connection
	// therefor a ping is necessary to ensure validity
	err = dbCon.Ping(context.Background())
	if err != nil {
		return nil, fmt.Errorf("unable to open database connection: %v", err)
	}

	p.db = dbCon
	return p.db, nil
}

// GetDB Used as a general way to get a database.
func (p *Postgres) GetDB() (*pgxpool.Pool, error) {
	if p.db != nil {
		return p.db, nil
	}
	if p.config != nil {
		return p.GetDatabase(p.config)
	}
	return nil, errors.New("config file not established")
}

// Setup Automatically creates and updates tables for all of our information.
func (p *Postgres) Setup(config *util.Config) error {
	if config == nil {
		return fmt.Errorf("no valid config supplied")
	}
	// Set up Validator
	p.validate = validator.New()
	log.Info("Setting up database.")
	// Connect to DB with database name.
	_, err := p.GetDatabase(config)
	if err != nil {
		return fmt.Errorf("error connecting to database; %v", err)
	}

	dbVersion := p.checkVersion()

	if dbVersion < 1 {
		err = p.createTables()
		if err != nil {
			return err
		}
	} else if dbVersion < database.CurrentVersion {
		log.Info(fmt.Sprintf("Updating database from verison %v to %v", dbVersion, database.CurrentVersion))
		err = p.updateTables(dbVersion, database.CurrentVersion)
		if err != nil {
			return err
		}
	}

	// Check if there's an account created.
	accounts, err := p.GetAccounts()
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
		err = p.validate.Struct(acc)
		if err != nil {
			return fmt.Errorf("error validating base admin account on setup: %v", err)
		}
		acc.Password, err = auth.HashPassword(config.AdminPass)
		if err != nil {
			return fmt.Errorf("error hashing admin account password on setup: %v", err)
		}
		_, err = p.AddAccount(acc)
		if err != nil {
			return fmt.Errorf("error adding admin account on setup: %v", err)
		}
	}
	return nil
}

func (p *Postgres) dropTables() error {
	db, err := p.GetDB()
	if err != nil {
		return fmt.Errorf("error connecting to database to drop tables: %v", err)
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.Exec(
		ctx,
		"DROP TABLE session, account_access, settings, account;",
	)
	if err != nil {
		return fmt.Errorf("error dropping tables: %v", err)
	}
	return nil
}

func (p *Postgres) SetSetting(name, value string) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.Exec(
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

func (p *Postgres) createTables() error {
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
		// ACCOUNT TABLE
		{
			name: "AccountTable",
			query: "CREATE TABLE IF NOT EXISTS account(" +
				"account_id BIGSERIAL NOT NULL, " +
				"account_name VARCHAR(100) NOT NULL, " +
				"account_email VARCHAR(100) NOT NULL, " +
				"account_password VARCHAR(300) NOT NULL, " +
				"account_type VARCHAR(20) NOT NULL, " +
				"account_wrong_pass INT NOT NULL DEFAULT 0, " +
				"account_locked BOOL DEFAULT FALSE, " +
				"account_locked_until BIGINT NOT NULL DEFAULT 0, " +
				"account_lockouts INT NOT NULL DEFAULT 0, " +
				"account_created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, " +
				"account_updated_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, " +
				"account_deleted BOOL DEFAULT FALSE, " +
				"PRIMARY KEY (account_id)" +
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
				"account_id BIGINT NOT NULL, " +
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
				"session_id VARCHAR(64) NOT NULL, " +
				"account_id BIGINT NOT NULL, " +
				"session_refresh_hash VARCHAR(64) NOT NULL, " +
				"session_expires_at BIGINT NOT NULL, " +
				"session_created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP, " +
				"UNIQUE(session_refresh_hash), " +
				"FOREIGN KEY (account_id) REFERENCES account(account_id), " +
				"PRIMARY KEY (session_id)" +
				");",
		},
		// UPDATE ACCOUNT FUNC
		{
			name: "UpdateAccountFunc",
			query: "CREATE OR REPLACE FUNCTION account_timestamp_column() " +
				"RETURNS TRIGGER AS $$ " +
				"BEGIN " +
				"NEW.account_updated_at = now();" +
				"RETURN NEW;" +
				"END;" +
				"$$ language 'plpgsql';",
		},
		// TRIGGERS FOR UPDATING UPDATED_AT timestamps
		{
			name:  "AccountTableTrigger",
			query: "CREATE TRIGGER update_account_timestamp BEFORE UPDATE ON account FOR EACH ROW EXECUTE PROCEDURE account_timestamp_column();",
		},
	}

	if p.db == nil {
		return fmt.Errorf("database not setup")
	}

	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()

	for _, single := range queries {
		log.Info(fmt.Sprintf("Executing query for: %s", single.name))
		_, err := p.db.Exec(ctx, single.query)
		if err != nil {
			return fmt.Errorf("error executing %s query: %v", single.name, err)
		}
	}

	err := p.SetSetting("version", strconv.Itoa(database.CurrentVersion))
	if err != nil {
		return err
	}

	return nil
}

func (p *Postgres) checkVersion() int {
	log.Info("Checking database version.")
	if p.db == nil {
		return -1
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	var name string
	var version string
	err := p.db.QueryRow(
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
// only differ by case.
func (p *Postgres) updateTables(oldVersion, newVersion int) error {
	if p.db == nil {
		return fmt.Errorf("database not set up")
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	tx, err := p.db.Begin(ctx)
	if err != nil {
		return fmt.Errorf("unable to start transaction: %v", err)
	}
	if oldVersion < 2 {
		_, err = tx.Exec(ctx, "ALTER TABLE account DROP CONSTRAINT IF EXISTS account_account_email_key;")
		if err != nil {
			tx.Rollback(ctx)
			return fmt.Errorf("error dropping account email constraint: %v", err)
		}
		_, err = tx.Exec(ctx, accountEmailIndex)
		if err != nil {
			tx.Rollback(ctx)
			return fmt.Errorf("error adding account email index: %v", err)
		}
	}
	_, err = tx.Exec(
		ctx,
		"UPDATE settings SET value=$1 WHERE name='version';",
		strconv.Itoa(newVersion),
	)
	if err != nil {
		tx.Rollback(ctx)
		return fmt.Errorf("error updating from version %d to %d: %v", oldVersion, newVersion, err)
	}
	err = tx.Commit(ctx)
	if err != nil {
		tx.Rollback(ctx)
		return fmt.Errorf("error committing transaction: %v", err)
	}
	return nil
}

func (p *Postgres) Close() {
	p.db.Close()
}
