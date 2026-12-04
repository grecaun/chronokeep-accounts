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

package util

import (
	"os"
	"strconv"
	"strings"

	"github.com/pkg/errors"
)

// GetConfig returns a config struct filled with values stored in local environment variables
func GetConfig() (*Config, error) {
	dbName := os.Getenv("DB_NAME")
	if dbName == "" {
		return nil, errors.New("DB_NAME not found in environment")
	}

	dbDriver := os.Getenv("DB_CONNECTOR")
	if dbDriver == "" {
		dbDriver = "postgres"
	}

	// SQLite only needs the file name.
	dbHost := os.Getenv("DB_HOST")
	if dbHost == "" && dbDriver != "sqlite" {
		return nil, errors.New("DB_HOST not found in environment")
	}

	dbPort, err := strconv.Atoi(os.Getenv("DB_PORT"))
	if (err != nil || dbPort < 0) && dbDriver != "sqlite" {
		return nil, errors.New("DB_PORT not found in environment")
	}

	dbUser := os.Getenv("DB_USER")
	if dbUser == "" && dbDriver != "sqlite" {
		return nil, errors.New("DB_USER not found in environment")
	}

	dbPassword := os.Getenv("DB_PASSWORD")

	port, err := strconv.Atoi(os.Getenv("PORT"))
	if err != nil || port < 200 {
		port = 8113
	}

	// The internal API is only for the other Chronokeep APIs. It listens on its own port, on the
	// loopback address unless told otherwise, and the firewall should keep everyone else out.
	internalHost := os.Getenv("INTERNAL_HOST")
	if internalHost == "" {
		internalHost = "127.0.0.1"
	}

	internalPort, err := strconv.Atoi(os.Getenv("INTERNAL_PORT"))
	if err != nil || internalPort < 200 {
		internalPort = 8114
	}
	if internalPort == port {
		return nil, errors.New("INTERNAL_PORT can't be the same as PORT")
	}

	// Every call to the internal API has to send this in the X-Internal-Key header.
	internal_key := os.Getenv("INTERNAL_KEY")
	if internal_key == "" || len(internal_key) < 20 {
		return nil, errors.New("INTERNAL_KEY not set or under 20 characters")
	}

	// The key access tokens are signed with. Run with -genkey to make one.
	signing_key := os.Getenv("SIGNING_KEY")
	if signing_key == "" {
		return nil, errors.New("SIGNING_KEY not set, run with -genkey to make one")
	}

	development := os.Getenv("VERSION") != "production"

	autotls := os.Getenv("AUTOTLS") == "enabled"

	admin_email := os.Getenv("ADMIN_EMAIL")
	admin_name := os.Getenv("ADMIN_NAME")
	admin_pass := os.Getenv("ADMIN_PASS")

	domain := os.Getenv("DOMAIN")

	// Email for alerts, such as an account being locked again and again. Leave SMTP_HOST unset to only log them.
	smtp_host := os.Getenv("SMTP_HOST")
	smtp_port, err := strconv.Atoi(os.Getenv("SMTP_PORT"))
	if err != nil || smtp_port <= 0 || smtp_port > 65535 {
		smtp_port = 587
	}
	smtp_user := os.Getenv("SMTP_USER")
	smtp_password := os.Getenv("SMTP_PASSWORD")
	smtp_from := os.Getenv("SMTP_FROM")
	if smtp_from == "" {
		smtp_from = smtp_user
	}
	alert_email := os.Getenv("ALERT_EMAIL")

	// IPs or CIDRs, separated by commas, that are never banned for probing (see handlers.ProbeBanner)
	var banAllowlist []string
	for _, entry := range strings.Split(os.Getenv("BAN_ALLOWLIST"), ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			banAllowlist = append(banAllowlist, entry)
		}
	}

	// Postgres connection strings for the results and remote databases, only used with -import.
	import_results := os.Getenv("IMPORT_RESULTS_DB")
	import_remote := os.Getenv("IMPORT_REMOTE_DB")

	return &Config{
		DBName:          dbName,
		DBHost:          dbHost,
		DBPort:          dbPort,
		DBUser:          dbUser,
		DBPassword:      dbPassword,
		DBDriver:        dbDriver,
		Port:            port,
		InternalHost:    internalHost,
		InternalPort:    internalPort,
		InternalKey:     internal_key,
		SigningKey:      signing_key,
		Development:     development,
		AutoTLS:         autotls,
		AdminEmail:      admin_email,
		AdminName:       admin_name,
		AdminPass:       admin_pass,
		SMTPHost:        smtp_host,
		SMTPPort:        smtp_port,
		SMTPUser:        smtp_user,
		SMTPPassword:    smtp_password,
		SMTPFrom:        smtp_from,
		AlertEmail:      alert_email,
		Domain:          domain,
		BanAllowlist:    banAllowlist,
		ImportResultsDB: import_results,
		ImportRemoteDB:  import_remote,
	}, nil
}

// Config is the struct that holds all of the config values for connecting to a database
type Config struct {
	DBName          string
	DBHost          string
	DBPort          int
	DBUser          string
	DBPassword      string
	DBDriver        string
	Port            int
	InternalHost    string
	InternalPort    int
	InternalKey     string
	SigningKey      string
	Development     bool
	AutoTLS         bool
	AdminEmail      string
	AdminName       string
	AdminPass       string
	SMTPHost        string
	SMTPPort        int
	SMTPUser        string
	SMTPPassword    string
	SMTPFrom        string
	AlertEmail      string
	Domain          string
	BanAllowlist    []string
	ImportResultsDB string
	ImportRemoteDB  string
	// Importing is set when running with -import. The first admin isn't made then, since the
	// import brings over the admins from results and remote.
	Importing       bool
}
