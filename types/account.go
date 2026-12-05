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

package types

import (
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/go-playground/validator/v10"
	"golang.org/x/crypto/bcrypt"
)

// ServiceTypes holds the APIs that use these accounts and the account types each one knows about.
// Adding a new API to the accounts means adding it here.
var ServiceTypes = map[string][]string{
	"results": {"admin", "free", "paid", "registration"},
	"remote":  {"admin", "free", "paid"},
}

// Account is a structure holding information on accounts that can log in to the APIs.
type Account struct {
	Identifier        int64  `json:"id"`
	Password          string `json:"-"`
	Name              string `json:"name" validate:"required"`
	Email             string `json:"email" validate:"email,required"`
	Type              string `json:"type" validate:"required"`
	Locked            bool   `json:"locked"`
	WrongPassAttempts int    `json:"-"`
	// LockedUntil is when a lock from too many wrong passwords ends, in Unix seconds.
	LockedUntil int64 `json:"-"`
	// Lockouts is how many times in a row the account has been locked without a successful login.
	Lockouts int `json:"-"`
	// Access is the account type for each API this account can use, keyed by the API's name.
	Access map[string]string `json:"access"`
}

// LockedForever is the LockedUntil of an account an admin locked. It stays locked until an admin
// unlocks it.
const LockedForever int64 = math.MaxInt64

// LockedByAdmin is true for an account an admin has locked. Only that kind of lock ends the
// account's sessions and turns its tokens away. A lock from wrong passwords only stops new logins,
// or anyone who knows an email could log its owner out everywhere just by guessing wrong.
func (a *Account) LockedByAdmin() bool {
	return a.Locked && a.LockedUntil == LockedForever
}

// CheckLock unlocks the account if its lock has run out. The stored lock stays until the next login
// updates it, so this is called whenever an account is read.
func (a *Account) CheckLock(now time.Time) {
	if a.Locked && a.LockedUntil <= now.Unix() {
		a.Locked = false
		a.WrongPassAttempts = 0
	}
}

// ServiceType returns the account type this account has on the given API, or an empty string if
// it can't use it. Admins are admins on every API.
func (a *Account) ServiceType(service string) string {
	output := ""
	if "admin" == a.Type {
		output = "admin"
	} else if a.Access != nil {
		output = a.Access[service]
	}
	return output
}

// Equals is used to check if the fields of an Account other than the identifier are identical.
func (a *Account) Equals(other *Account) bool {
	if other == nil {
		return false
	}
	return a.Name == other.Name &&
		a.Email == other.Email &&
		a.Type == other.Type
}

// PasswordIsHashed is used to check if a password has been hashed for insert into the database.
func (a *Account) PasswordIsHashed() bool {
	err := bcrypt.CompareHashAndPassword([]byte(a.Password), []byte(""))
	switch err.(type) {
	case bcrypt.InvalidHashPrefixError:
		return false
	case nil:
		// CompareHashAndPassword only returns nil if the password matches, empty string should NEVER be a correct password.
		return false
	default:
		// Check for hash too short (i.e. starts with $ but not long enough to be a hash value)
		if err.Error() == "crypto/bcrypt: hashedSecret too short to be a bcrypted password" {
			return false
		}
	}
	return true
}

// Validate Ensures that the struct is viable for entry into the database.
func (a *Account) Validate(validate *validator.Validate) error {
	valid := false
	switch a.Type {
	case "admin":
		valid = true
	case "user":
		valid = true
	}
	if !valid {
		return errors.New("invalid account type specified")
	}
	for service, accessType := range a.Access {
		err := ValidateAccess(service, accessType)
		if err != nil {
			return err
		}
	}
	return validate.Struct(a)
}

// ValidateAccess checks that the API exists and knows about the account type given for it.
func ValidateAccess(service, accessType string) error {
	types, ok := ServiceTypes[service]
	if !ok {
		return fmt.Errorf("unknown api: %v", service)
	}
	for _, t := range types {
		if t == accessType {
			return nil
		}
	}
	return fmt.Errorf("invalid account type for %v: %v", service, accessType)
}
