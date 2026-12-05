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
	"chronokeep/accounts/database"
	"chronokeep/accounts/types"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const accountColumns = "account_id, account_name, account_email, account_type, account_password, account_locked, account_wrong_pass, account_locked_until, account_lockouts"

func scanAccount(row *sql.Rows) (*types.Account, error) {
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

func (s *SQLite) getAccountInternal(email *string, id *int64) (*types.Account, error) {
	db, err := s.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	var res *sql.Rows
	if email != nil {
		res, err = db.QueryContext(
			ctx,
			"SELECT "+accountColumns+" FROM account WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?);",
			email,
		)
	} else if id != nil {
		res, err = db.QueryContext(
			ctx,
			"SELECT "+accountColumns+" FROM account WHERE account_deleted=FALSE AND account_id=?;",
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
	res, err = db.QueryContext(
		ctx,
		"SELECT access_service, access_type FROM account_access WHERE account_id=?;",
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
func (s *SQLite) GetAccount(email string) (*types.Account, error) {
	return s.getAccountInternal(&email, nil)
}

// GetAccountByID Gets an account based upon the Account ID.
func (s *SQLite) GetAccountByID(id int64) (*types.Account, error) {
	return s.getAccountInternal(nil, &id)
}

// GetAccounts Get all accounts that have not been deleted.
func (s *SQLite) GetAccounts() ([]types.Account, error) {
	db, err := s.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.QueryContext(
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
	res, err = db.QueryContext(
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
func (s *SQLite) AddAccount(account types.Account) (*types.Account, error) {
	// Check if password has been hashed.
	if !account.PasswordIsHashed() {
		return nil, errors.New("password not hashed")
	}
	db, err := s.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("unable to start transaction: %v", err)
	}
	res, err := tx.ExecContext(
		ctx,
		"INSERT INTO account(account_name, account_email, account_type, account_password) VALUES (?, ?, ?, ?);",
		account.Name,
		account.Email,
		account.Type,
		account.Password,
	)
	if err != nil {
		tx.Rollback()
		return nil, fmt.Errorf("unable to add account: %v", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		tx.Rollback()
		return nil, fmt.Errorf("unable to determine id for account: %v", err)
	}
	access := make(map[string]string)
	for service, accessType := range account.Access {
		_, err = tx.ExecContext(
			ctx,
			"INSERT INTO account_access(account_id, access_service, access_type) VALUES (?, ?, ?);",
			id,
			service,
			accessType,
		)
		if err != nil {
			tx.Rollback()
			return nil, fmt.Errorf("unable to add account access: %v", err)
		}
		access[service] = accessType
	}
	err = tx.Commit()
	if err != nil {
		tx.Rollback()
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
func (s *SQLite) GetDeletedAccountIDs() ([]int64, error) {
	db, err := s.GetDB()
	if err != nil {
		return nil, err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.QueryContext(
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
func (s *SQLite) DeleteAccount(id int64) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.ExecContext(
		ctx,
		"UPDATE account SET account_deleted=TRUE WHERE account_id=?",
		id,
	)
	if err != nil {
		return fmt.Errorf("error deleting account: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on delete account: %v", err)
	}
	if rows != 1 {
		return fmt.Errorf("error deleting account, rows affected: %v", rows)
	}
	_, err = db.ExecContext(
		ctx,
		"DELETE FROM session WHERE account_id=?;",
		id,
	)
	if err != nil {
		return fmt.Errorf("error deleting sessions for account: %v", err)
	}
	return nil
}

// UpdateAccount Updates account information in the database.
func (s *SQLite) UpdateAccount(account types.Account) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.ExecContext(
		ctx,
		"UPDATE account SET account_name=?, account_type=?, account_updated_at=CURRENT_TIMESTAMP WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?)",
		account.Name,
		account.Type,
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error updating account: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on update account: %v", err)
	}
	if rows != 1 {
		return fmt.Errorf("error updating account, rows affected: %v", rows)
	}
	return nil
}

// ChangePassword Updates a user's password.
func (s *SQLite) ChangePassword(email, newPassword string) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.ExecContext(
		ctx,
		"UPDATE account SET account_password=? WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?);",
		newPassword,
		email,
	)
	if err != nil {
		return fmt.Errorf("error changing password: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on change password: %v", err)
	}
	if rows != 1 {
		return fmt.Errorf("error changing password, rows affected: %v", rows)
	}
	return nil
}

// ChangeEmail Updates an account email.
func (s *SQLite) ChangeEmail(oldEmail, newEmail string) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.ExecContext(
		ctx,
		"UPDATE account SET account_email=? WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?);",
		newEmail,
		oldEmail,
	)
	if err != nil {
		return fmt.Errorf("error updating account email: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on change email: %v", err)
	}
	if rows != 1 {
		return fmt.Errorf("error changing email, rows affected: %v", rows)
	}
	return nil
}

// InvalidPassword Increments/locks an account due to an invalid password. The lock only stops new
// logins: the account's sessions keep working, so guessing someone's password can't log them out.
func (s *SQLite) InvalidPassword(account types.Account) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	pAcc, err := s.GetAccount(account.Email)
	if err != nil {
		return fmt.Errorf("error trying to retrieve account: %v", err)
	}
	if pAcc == nil {
		return errors.New("account not found")
	}
	// Work out the new lock state from the account as read, which has already unlocked it if its lock ran
	// out, then store all of it.
	database.FailedLogin(pAcc, time.Now())
	res, err := db.ExecContext(
		ctx,
		"UPDATE account SET account_locked=?, account_wrong_pass=?, account_locked_until=?, "+
			"account_lockouts=? WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?);",
		pAcc.Locked,
		pAcc.WrongPassAttempts,
		pAcc.LockedUntil,
		pAcc.Lockouts,
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error updating invalid password information: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on invalid password: %v", err)
	}
	if rows != 1 {
		return fmt.Errorf("error updating invalid password information, rows affected: %v", rows)
	}
	return nil
}

// ValidPassword Resets the incorrect password on an account.
func (s *SQLite) ValidPassword(account types.Account) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	acc, err := s.GetAccount(account.Email)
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
	_, err = db.ExecContext(
		ctx,
		"UPDATE account SET account_wrong_pass=0, account_locked=FALSE, account_locked_until=0, "+
			"account_lockouts=0 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?);",
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error updating valid password information: %v", err)
	}
	return nil
}

// UnlockAccount Unlocks an account that's been locked.
func (s *SQLite) UnlockAccount(account types.Account) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	if !account.Locked {
		return errors.New("account not locked")
	}
	res, err := db.ExecContext(
		ctx,
		"UPDATE account SET account_wrong_pass=0, account_locked=FALSE, account_locked_until=0, "+
			"account_lockouts=0 WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?);",
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error unlocking account: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on unlock account: %v", err)
	}
	if rows != 1 {
		return fmt.Errorf("error unlocking account, rows affected: %v", rows)
	}
	return nil
}

// LockAccount Locks an account until an admin unlocks it. Locking an account also logs it out
// everywhere.
func (s *SQLite) LockAccount(account types.Account) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	res, err := db.ExecContext(
		ctx,
		"UPDATE account SET account_locked=TRUE, account_locked_until=? WHERE account_deleted=FALSE AND LOWER(account_email)=LOWER(?);",
		database.LockedForever,
		account.Email,
	)
	if err != nil {
		return fmt.Errorf("error locking account: %v", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("error checking rows affected on lock account: %v", err)
	}
	if rows != 1 {
		return fmt.Errorf("error locking account, rows affected: %v", rows)
	}
	_, err = db.ExecContext(
		ctx,
		"DELETE FROM session WHERE account_id=?;",
		account.Identifier,
	)
	if err != nil {
		return fmt.Errorf("error deleting sessions for locked account: %v", err)
	}
	return nil
}

// SetAccess Sets the account type an account has on an API. An empty type takes its access away.
func (s *SQLite) SetAccess(account int64, service, accessType string) error {
	db, err := s.GetDB()
	if err != nil {
		return err
	}
	ctx, cancelfunc := context.WithTimeout(context.Background(), time.Second*5)
	defer cancelfunc()
	if accessType == "" {
		_, err = db.ExecContext(
			ctx,
			"DELETE FROM account_access WHERE account_id=? AND access_service=?;",
			account,
			service,
		)
	} else {
		_, err = db.ExecContext(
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
