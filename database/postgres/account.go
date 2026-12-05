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
	"chronokeep/accounts/database"
	"chronokeep/accounts/types"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const accountColumns = "account_id, account_name, account_email, account_type, account_password, account_locked, account_wrong_pass, account_locked_until, account_lockouts"

func scanAccount(row pgx.Rows) (*types.Account, error) {
	var account types.Account
	err := row.Scan(
		&account.Identifier,
		&account.Name,
		&account.Email,
		&account.Type,
		&account.Password,
		&account.Locked,
		&account.WrongPassAttempts,
		&account.LockedUntil,
		&account.Lockouts,
	)
	if err != nil {
		return nil, fmt.Errorf("error getting account information: %v", err)
	}
	account.CheckLock(time.Now())
	account.Access = make(map[string]string)
	return &account, nil
}

func (p *Postgres) getAccountInternal(email *string, id *int64) (*types.Account, error) {
	db, err := p.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	var res pgx.Rows
	if email != nil {
		res, err = db.Query(
			ctx,
			"SELECT "+accountColumns+" FROM account WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($1);",
			email,
		)
	} else if id != nil {
		res, err = db.Query(
			ctx,
			"SELECT "+accountColumns+" FROM account WHERE account_deleted=FALSE AND account_id=$1;",
			id,
		)
	} else {
		return nil, errors.New("no valid identifying value provided to internal method")
	}
	if err != nil {
		return nil, fmt.Errorf("error retrieving account: %v", err)
	}
	var outAccount *types.Account
	if res.Next() {
		outAccount, err = scanAccount(res)
		if err != nil {
			res.Close()
			return nil, err
		}
	}
	res.Close()
	if outAccount == nil {
		return nil, nil
	}
	// Fill in which APIs the account can use.
	res, err = db.Query(
		ctx,
		"SELECT access_service, access_type FROM account_access WHERE account_id=$1;",
		outAccount.Identifier,
	)
	if err != nil {
		return nil, fmt.Errorf("error retrieving account access: %v", err)
	}
	defer res.Close()
	for res.Next() {
		var service, accessType string
		err = res.Scan(&service, &accessType)
		if err != nil {
			return nil, fmt.Errorf("error getting account access: %v", err)
		}
		outAccount.Access[service] = accessType
	}
	return outAccount, nil
}

// GetAccount Gets an account based on the email address provided.
func (p *Postgres) GetAccount(email string) (*types.Account, error) {
	return p.getAccountInternal(&email, nil)
}

// GetAccountByID Gets an account based upon the Account ID.
func (p *Postgres) GetAccountByID(id int64) (*types.Account, error) {
	return p.getAccountInternal(nil, &id)
}

// GetAccounts Get all accounts that have not been deleted.
func (p *Postgres) GetAccounts() ([]types.Account, error) {
	db, err := p.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.Query(
		ctx,
		"SELECT "+accountColumns+" FROM account WHERE account_deleted=FALSE ORDER BY account_id;",
	)
	if err != nil {
		return nil, fmt.Errorf("error retrieving accounts: %v", err)
	}
	var outAccounts []types.Account
	indexes := make(map[int64]int)
	for res.Next() {
		account, err := scanAccount(res)
		if err != nil {
			res.Close()
			return nil, err
		}
		indexes[account.Identifier] = len(outAccounts)
		outAccounts = append(outAccounts, *account)
	}
	res.Close()
	// Fill in which APIs each account can use.
	res, err = db.Query(
		ctx,
		"SELECT account_id, access_service, access_type FROM account_access;",
	)
	if err != nil {
		return nil, fmt.Errorf("error retrieving account access: %v", err)
	}
	defer res.Close()
	for res.Next() {
		var id int64
		var service, accessType string
		err = res.Scan(&id, &service, &accessType)
		if err != nil {
			return nil, fmt.Errorf("error getting account access: %v", err)
		}
		if ix, ok := indexes[id]; ok {
			outAccounts[ix].Access[service] = accessType
		}
	}
	return outAccounts, nil
}

// AddAccount Adds an account to the database, along with the APIs it can use.
func (p *Postgres) AddAccount(account types.Account) (*types.Account, error) {
	// Check if password has been hashed.
	if !account.PasswordIsHashed() {
		return nil, errors.New("password not hashed")
	}
	db, err := p.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	tx, err := db.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("unable to start transaction: %v", err)
	}
	var id int64
	err = tx.QueryRow(
		ctx,
		"INSERT INTO account(account_name, account_email, account_type, account_password) VALUES ($1, $2, $3, $4) RETURNING (account_id);",
		account.Name,
		account.Email,
		account.Type,
		account.Password,
	).Scan(&id)
	if err != nil {
		tx.Rollback(ctx)
		return nil, fmt.Errorf("unable to add account: %v", err)
	}
	access := make(map[string]string)
	for service, accessType := range account.Access {
		_, err = tx.Exec(
			ctx,
			"INSERT INTO account_access(account_id, access_service, access_type) VALUES ($1, $2, $3);",
			id,
			service,
			accessType,
		)
		if err != nil {
			tx.Rollback(ctx)
			return nil, fmt.Errorf("unable to add account access: %v", err)
		}
		access[service] = accessType
	}
	err = tx.Commit(ctx)
	if err != nil {
		tx.Rollback(ctx)
		return nil, fmt.Errorf("error committing transaction: %v", err)
	}
	return &types.Account{
		Identifier: id,
		Name:       account.Name,
		Email:      account.Email,
		Type:       account.Type,
		Access:     access,
	}, nil
}

// GetDeletedAccountIDs Gets the id of every account that's been deleted, so the other APIs can stop
// taking their keys.
func (p *Postgres) GetDeletedAccountIDs() ([]int64, error) {
	db, err := p.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.Query(
		ctx,
		"SELECT account_id FROM account WHERE account_deleted=TRUE ORDER BY account_id;",
	)
	if err != nil {
		return nil, fmt.Errorf("error retrieving deleted accounts: %v", err)
	}
	defer res.Close()
	ids := make([]int64, 0)
	for res.Next() {
		var id int64
		err = res.Scan(&id)
		if err != nil {
			return nil, fmt.Errorf("error getting deleted account: %v", err)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// DeleteAccount Deletes an account from view, does not permanently delete from database.
// It also logs the account out everywhere.
func (p *Postgres) DeleteAccount(id int64) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.Exec(
		ctx,
		"UPDATE account SET account_deleted=TRUE WHERE account_id=$1",
		id,
	)
	if err != nil {
		return fmt.Errorf("error deleting account: %v", err)
	}
	if res.RowsAffected() != 1 {
		return fmt.Errorf("error deleting account, rows affected: %v", res.RowsAffected())
	}
	_, err = db.Exec(
		ctx,
		"DELETE FROM session WHERE account_id=$1;",
		id,
	)
	if err != nil {
		return fmt.Errorf("error deleting sessions for account: %v", err)
	}
	return nil
}

// UpdateAccount Updates account information in the database.
func (p *Postgres) UpdateAccount(account types.Account) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.Exec(
		ctx,
		"UPDATE account SET account_name=$1, account_type=$2 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($3)",
		account.Name,
		account.Type,
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error updating account: %v", err)
	}
	if res.RowsAffected() != 1 {
		return fmt.Errorf("error updating account, rows affected: %v", res.RowsAffected())
	}
	return nil
}

// ChangePassword Updates a user's password.
func (p *Postgres) ChangePassword(email, newPassword string) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.Exec(
		ctx,
		"UPDATE account SET account_password=$1 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($2);",
		newPassword,
		email,
	)
	if err != nil {
		return fmt.Errorf("error changing password: %v", err)
	}
	if res.RowsAffected() != 1 {
		return fmt.Errorf("error changing password, rows affected: %v", res.RowsAffected())
	}
	return nil
}

// ChangeEmail Updates an account email.
func (p *Postgres) ChangeEmail(oldEmail, newEmail string) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.Exec(
		ctx,
		"UPDATE account SET account_email=$1 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($2);",
		newEmail,
		oldEmail,
	)
	if err != nil {
		return fmt.Errorf("error updating account email: %v", err)
	}
	if res.RowsAffected() != 1 {
		return fmt.Errorf("error changing email, rows affected: %v", res.RowsAffected())
	}
	return nil
}

// InvalidPassword Increments/locks an account due to an invalid password. The lock only stops new
// logins: the account's sessions keep working, so guessing someone's password can't log them out.
func (p *Postgres) InvalidPassword(account types.Account) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	pAcc, err := p.GetAccount(account.Email)
	if err != nil {
		return fmt.Errorf("error trying to retrieve account: %v", err)
	}
	if pAcc == nil {
		return errors.New("account not found")
	}
	// Work out the new lock state from the account as read, which has already unlocked it if its lock ran
	// out, then store all of it.
	database.FailedLogin(pAcc, time.Now())
	res, err := db.Exec(
		ctx,
		"UPDATE account SET account_locked=$1, account_wrong_pass=$2, account_locked_until=$3, "+
			"account_lockouts=$4 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($5);",
		pAcc.Locked,
		pAcc.WrongPassAttempts,
		pAcc.LockedUntil,
		pAcc.Lockouts,
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error updating invalid password information: %v", err)
	}
	if res.RowsAffected() != 1 {
		return fmt.Errorf("error updating invalid password information, rows affected: %v", res.RowsAffected())
	}
	return nil
}

// ValidPassword Resets the incorrect password on an account.
func (p *Postgres) ValidPassword(account types.Account) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	acc, err := p.GetAccount(account.Email)
	if err != nil {
		return fmt.Errorf("error retrieving account to check locked status: %v", err)
	}
	if acc == nil {
		return errors.New("account not found")
	}
	if acc.Locked {
		return errors.New("account locked")
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	_, err = db.Exec(
		ctx,
		"UPDATE account SET account_wrong_pass=0, account_locked=FALSE, account_locked_until=0, "+
			"account_lockouts=0 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($1);",
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error updating valid password information: %v", err)
	}
	return nil
}

// UnlockAccount Unlocks an account that's been locked.
func (p *Postgres) UnlockAccount(account types.Account) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	if !account.Locked {
		return errors.New("account not locked")
	}
	res, err := db.Exec(
		ctx,
		"UPDATE account SET account_wrong_pass=0, account_locked=FALSE, account_locked_until=0, "+
			"account_lockouts=0 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($1);",
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error unlocking account: %v", err)
	}
	if res.RowsAffected() != 1 {
		return fmt.Errorf("error unlocking account, rows affected: %v", res.RowsAffected())
	}
	return nil
}

// LockAccount Locks an account until an admin unlocks it. Locking an account also logs it out
// everywhere.
func (p *Postgres) LockAccount(account types.Account) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.Exec(
		ctx,
		"UPDATE account SET account_locked=TRUE, account_locked_until=$1 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER($2);",
		database.LockedForever,
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error locking account: %v", err)
	}
	if res.RowsAffected() != 1 {
		return fmt.Errorf("error locking account, rows affected: %v", res.RowsAffected())
	}
	_, err = db.Exec(
		ctx,
		"DELETE FROM session WHERE account_id=$1;",
		account.Identifier,
	)
	if err != nil {
		return fmt.Errorf("error deleting sessions for locked account: %v", err)
	}
	return nil
}

// SetAccess Sets the account type an account has on an API. An empty type takes its access away.
func (p *Postgres) SetAccess(account int64, service, accessType string) error {
	db, err := p.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	if accessType == "" {
		_, err = db.Exec(
			ctx,
			"DELETE FROM account_access WHERE account_id=$1 AND access_service=$2;",
			account,
			service,
		)
	} else {
		_, err = db.Exec(
			ctx,
			"INSERT INTO account_access(account_id, access_service, access_type) VALUES ($1, $2, $3) "+
				"ON CONFLICT (account_id, access_service) DO UPDATE SET access_type=$3;",
			account,
			service,
			accessType,
		)
	}
	if err != nil {
		return fmt.Errorf("error setting account access: %v", err)
	}
	return nil
}
