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
	"chronokeep/accounts/types"
	"fmt"
	"net/http"
	"net/smtp"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
)

const (
	// lockoutAlertAt is how many locks in a row, without a successful login in between, before an
	// email is sent about it. Each lock after that sends another.
	lockoutAlertAt = 3
	appName        = "Chronokeep"
)

var (
	// loginFailureTime is how long every failed login takes. It's longer than checking a password, so
	// a wrong password, an unknown email and a locked account all take the same time.
	loginFailureTime = time.Second * 2
	// accountLogins has a lock for each account that's tried to log in, so only one login at a time is
	// checked for an account. Without it, guesses sent together could all be checked before the
	// account locked. It's keyed by account ID, so unknown emails don't add to it.
	accountLogins sync.Map
)

// lockLogins makes other logins for the account wait until the returned function is called.
func lockLogins(id int64) func() {
	mu, _ := accountLogins.LoadOrStore(id, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

// checkLogin checks a login's email and password, and records a wrong password. It returns the
// account and http.StatusOK when the login is good.
func checkLogin(request types.LoginRequest) (*types.Account, int, error) {
	account, err := database.GetAccount(request.Email)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if account == nil {
		// Take as long as checking a real password would.
		spendPasswordCheck(request.Password)
		return nil, http.StatusUnauthorized, fmt.Errorf("user not found: %v", request.Email)
	}
	defer lockLogins(account.Identifier)()
	// Read it again now that no other login for this account is running, in case one just locked it.
	// Read it by id, since its email could be a new account's by now if it was just deleted.
	account, err = database.GetAccountByID(account.Identifier)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	if account == nil {
		spendPasswordCheck(request.Password)
		return nil, http.StatusUnauthorized, fmt.Errorf("user not found: %v", request.Email)
	}
	// Don't check the real password on a locked account, or someone could keep guessing while it's
	// locked and only stop when they got in, but take as long as checking it would.
	if account.Locked {
		spendPasswordCheck(request.Password)
		return nil, http.StatusUnauthorized, fmt.Errorf("account locked: %v", account.Email)
	}
	err = auth.VerifyPassword(account.Password, request.Password)
	if err != nil {
		if dbErr := database.InvalidPassword(*account); dbErr != nil {
			log.Errorf("error recording a wrong password for %v: %v", account.Email, dbErr)
		}
		updated, dbErr := database.GetAccount(account.Email)
		if dbErr == nil && updated != nil && updated.Locked && updated.Lockouts >= lockoutAlertAt {
			sendLockoutAlert(*updated)
		}
		return nil, http.StatusUnauthorized, err
	}
	err = database.ValidPassword(*account)
	if err != nil {
		return nil, http.StatusInternalServerError, err
	}
	return account, http.StatusOK, nil
}

// sendLockoutAlert emails the account's owner, and ALERT_EMAIL if it's set, that the account has been
// locked again and again. It's sent in the background so it doesn't slow down the login's answer.
// Without SMTP_HOST it's only logged.
func sendLockoutAlert(account types.Account) {
	until := time.Unix(account.LockedUntil, 0).UTC().Format("2006-01-02 15:04 MST")
	log.Warnf("%v has been locked %v times in a row, now until %v.", account.Email, account.Lockouts, until)
	if config == nil || config.SMTPHost == "" {
		return
	}
	to := []string{account.Email}
	if config.AlertEmail != "" && !strings.EqualFold(config.AlertEmail, account.Email) {
		to = append(to, config.AlertEmail)
	}
	subject := fmt.Sprintf("%v account locked %v times", appName, account.Lockouts)
	body := fmt.Sprintf(
		"The %v account for %v has been locked %v times in a row because of wrong passwords. "+
			"It's locked until %v, and each lock in a row is longer than the last, up to a day.\r\n\r\n"+
			"If this wasn't you, someone may be trying to guess the password. Logging in successfully after "+
			"the lock ends resets the count.\r\n",
		appName,
		account.Email,
		account.Lockouts,
		until,
	)
	message := fmt.Sprintf(
		"From: %v\r\nTo: %v\r\nSubject: %v\r\nDate: %v\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n%v",
		config.SMTPFrom,
		strings.Join(to, ", "),
		subject,
		time.Now().Format(time.RFC1123Z),
		body,
	)
	address := fmt.Sprintf("%v:%v", config.SMTPHost, config.SMTPPort)
	var smtpAuth smtp.Auth
	if config.SMTPUser != "" {
		smtpAuth = smtp.PlainAuth("", config.SMTPUser, config.SMTPPassword, config.SMTPHost)
	}
	from := config.SMTPFrom
	go func() {
		if err := smtp.SendMail(address, smtpAuth, from, to, []byte(message)); err != nil {
			log.Errorf("error sending lockout alert for %v: %v", account.Email, err)
		}
	}()
}
