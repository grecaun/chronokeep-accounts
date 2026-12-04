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
	"chronokeep/accounts/database"
	"chronokeep/accounts/types"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	log "github.com/sirupsen/logrus"
)

// sourceAccount is an account as the results and remote databases store it.
type sourceAccount struct {
	Name     string
	Email    string
	Password string
	Type     string
}

// Import copies the accounts from the results and remote databases into this one. Accounts are
// matched by email, ignoring case. When both have the same email the results name and password
// are kept, and the account gets access to both APIs with the type it had on each. An account
// that's an admin on either becomes an admin here.
//
// It can be run again; it brings existing accounts back in line with results and remote, which
// means a password changed here since is put back to the results one.
func Import(target database.Database, resultsDB, remoteDB string) error {
	if resultsDB == "" && remoteDB == "" {
		return errors.New("set IMPORT_RESULTS_DB and/or IMPORT_REMOTE_DB to import accounts")
	}
	// Results goes first so its names and passwords win.
	if resultsDB != "" {
		accounts, err := readAccounts(resultsDB)
		if err != nil {
			return fmt.Errorf("error reading results accounts: %v", err)
		}
		log.Infof("Importing %v accounts from results.", len(accounts))
		for _, account := range accounts {
			err = importAccount(target, account, "results", true)
			if err != nil {
				return err
			}
		}
	}
	if remoteDB != "" {
		accounts, err := readAccounts(remoteDB)
		if err != nil {
			return fmt.Errorf("error reading remote accounts: %v", err)
		}
		log.Infof("Importing %v accounts from remote.", len(accounts))
		for _, account := range accounts {
			err = importAccount(target, account, "remote", false)
			if err != nil {
				return err
			}
		}
	}
	log.Info("Finished importing accounts.")
	return nil
}

// readAccounts gets every account that hasn't been deleted from a results or remote database.
func readAccounts(conString string) ([]sourceAccount, error) {
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*30)
	defer cancelfunc()
	conn, err := pgx.Connect(ctx, conString)
	if err != nil {
		return nil, fmt.Errorf("unable to connect: %v", err)
	}
	defer conn.Close(context.Background())
	res, err := conn.Query(
		ctx,
		"SELECT account_name, account_email, account_password, account_type FROM account WHERE account_deleted=FALSE ORDER BY account_id;",
	)
	if err != nil {
		return nil, fmt.Errorf("error retrieving accounts: %v", err)
	}
	defer res.Close()
	var output []sourceAccount
	for res.Next() {
		var account sourceAccount
		err = res.Scan(
			&account.Name,
			&account.Email,
			&account.Password,
			&account.Type,
		)
		if err != nil {
			return nil, fmt.Errorf("error getting account information: %v", err)
		}
		output = append(output, account)
	}
	return output, nil
}

// findAccount finds an account by email, ignoring case.
func findAccount(target database.Database, email string) (*types.Account, error) {
	accounts, err := target.GetAccounts()
	if err != nil {
		return nil, err
	}
	for _, account := range accounts {
		if strings.EqualFold(account.Email, email) {
			return &account, nil
		}
	}
	return nil, nil
}

// importAccount adds or updates one account from the API named in service. keepPassword says
// whether this API's name and password win over what's already here.
func importAccount(target database.Database, source sourceAccount, service string, keepPassword bool) error {
	err := types.ValidateAccess(service, source.Type)
	if err != nil {
		log.Warnf("Skipping %v from %v: %v", source.Email, service, err)
		return nil
	}
	accountType := "user"
	if "admin" == source.Type {
		accountType = "admin"
	}
	existing, err := findAccount(target, source.Email)
	if err != nil {
		return fmt.Errorf("error looking up %v: %v", source.Email, err)
	}
	if existing == nil {
		log.Infof("Adding %v from %v as %v.", source.Email, service, source.Type)
		_, err = target.AddAccount(types.Account{
			Name:     source.Name,
			Email:    source.Email,
			Password: source.Password,
			Type:     accountType,
			Access: map[string]string{
				service: source.Type,
			},
		})
		if err != nil {
			return fmt.Errorf("error adding %v: %v", source.Email, err)
		}
		return nil
	}
	log.Infof("Updating %v with %v access as %v.", existing.Email, service, source.Type)
	// Being an admin on either API makes the account an admin here.
	if "admin" == existing.Type {
		accountType = "admin"
	}
	name := existing.Name
	if keepPassword {
		name = source.Name
		err = target.ChangePassword(existing.Email, source.Password)
		if err != nil {
			return fmt.Errorf("error setting password for %v: %v", existing.Email, err)
		}
	}
	err = target.UpdateAccount(types.Account{
		Name:  name,
		Email: existing.Email,
		Type:  accountType,
	})
	if err != nil {
		return fmt.Errorf("error updating %v: %v", existing.Email, err)
	}
	err = target.SetAccess(existing.Identifier, service, source.Type)
	if err != nil {
		return fmt.Errorf("error setting %v access for %v: %v", service, existing.Email, err)
	}
	return nil
}
