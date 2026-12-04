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

package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"chronokeep/accounts/auth"
	"chronokeep/accounts/handlers"
	"chronokeep/accounts/util"

	"github.com/labstack/echo/v5"
	"github.com/labstack/echo/v5/middleware"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	log "github.com/sirupsen/logrus"
)

func main() {
	genkey := flag.Bool("genkey", false, "print a new SIGNING_KEY and exit")
	runImport := flag.Bool("import", false, "copy accounts from the results and remote databases, then exit")
	flag.Parse()

	if *genkey {
		key, err := auth.NewSigningKey()
		if err != nil {
			log.Fatal("Failed to make signing key. ", err)
		}
		fmt.Println(key)
		return
	}

	log.Info("Starting accounts.")
	config, err := util.GetConfig()
	if err != nil {
		log.Fatal("Failed to get configuration. ", err)
	}

	config.Importing = *runImport

	log.Info("Calling handler setup.")
	// Handlers has a setup function which sets up the database for use.
	err = handlers.Setup(config)
	defer handlers.Finalize()
	if err != nil {
		log.Fatalf("Error setting up database. %v", err)
	}

	if *runImport {
		err = handlers.ImportAccounts()
		if err != nil {
			log.Fatalf("Error importing accounts. %v", err)
		}
		return
	}

	// Clear out expired sessions every hour.
	go func() {
		for {
			handlers.ClearExpiredSessions()
			time.Sleep(time.Hour)
		}
	}()

	handler := handlers.Handler{}
	// Setup the Handler for validator
	handler.Setup()

	// The internal API runs on its own port so the firewall can keep everyone but the other APIs out.
	internal := echo.New()
	internal.Use(middleware.Recover())
	handler.BindInternal(internal.Group(""))
	internal.Any("/health", func(c *echo.Context) error {
		return c.NoContent(http.StatusNoContent)
	})
	go func() {
		address := net.JoinHostPort(config.InternalHost, strconv.Itoa(config.InternalPort))
		log.Info("Starting internal echo server on ", address)
		log.Fatal(internal.Start(address))
	}()

	e := echo.New()
	// Behind nginx every connection is from the loopback address, so find the real client's.
	e.IPExtractor = handlers.ClientIP()

	// Ban IPs that go looking for exploits (.env, .php, .git and so on). This runs before
	// routing and logging, so banned IPs are turned away without filling the logs.
	probeBanner, err := handlers.NewProbeBanner(config.BanAllowlist)
	if err != nil {
		log.Fatal("Failed to set up probe bans. ", err)
	}
	e.Pre(probeBanner.Middleware())

	log.Info("Setting up base middleware.")
	// Set up Recover and Logger middleware
	e.Use(middleware.Recover())
	logger := slog.New(slog.NewTextHandler(os.Stdout, nil))
	e.Use(middleware.RequestLoggerWithConfig(middleware.RequestLoggerConfig{
		LogStatus:   true,
		LogURI:      true,
		LogMethod:   true,
		LogLatency:  true,
		HandleError: true, // forwards error to the global error handler
		LogValuesFunc: func(c *echo.Context, v middleware.RequestLoggerValues) error {
			if v.Error == nil {
				logger.LogAttrs(context.Background(), slog.LevelInfo, "REQUEST",
					slog.String("latency", v.Latency.String()),
					slog.String("method", v.Method),
					slog.Int("status", v.Status),
					slog.String("uri", v.URI),
				)
			} else {
				logger.LogAttrs(context.Background(), slog.LevelInfo, "REQUEST",
					slog.String("latency", v.Latency.String()),
					slog.String("method", v.Method),
					slog.Int("status", v.Status),
					slog.String("uri", v.URI),
					slog.String("err", v.Error.Error()),
				)
			}
			return nil
		},
		Skipper: healthEndpointSkipper,
	}))
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		AllowOrigins: []string{
			"*",
		},
	}))

	log.Info("Binding ")
	// Set up API handlers.
	handler.Bind(e.Group(""))
	handler.BindRestricted(e.Group(""))

	e.Any("/health", func(c *echo.Context) error {
		return c.NoContent(http.StatusNoContent)
	})

	if config.Development {
		e.Use(middleware.BodyDumpWithConfig(middleware.BodyDumpConfig{
			Handler: func(c *echo.Context, req []byte, res []byte, err error) {
				log.Info("Request Log: ", util.RedactBody(req))
				log.Info("Request Header: ", util.RedactHeader(c.Request().Header))
				log.Info("Response Log: ", util.RedactBody(res))
				log.Info("Response Error: ", err)
			},
			Skipper: healthEndpointSkipper,
		}))
	}
	if !config.AutoTLS {
		log.Info("Starting non https echo server.")
		log.Fatal(e.Start(":" + strconv.Itoa(config.Port)))
	} else {
		log.Info("Starting auto tls echo server.")
		// Set up auto tls manager - Cache certificates
		autoTLSManager := autocert.Manager{
			Prompt: autocert.AcceptTOS,
			Cache:  autocert.DirCache("/var/www/.cache"),
		}
		// Set up TLS with auto certificate if not a debug environment.
		if !config.Development {
			autoTLSManager.HostPolicy = autocert.HostWhitelist(config.Domain)
		}
		e.Pre(middleware.HTTPSRedirect())
		s := http.Server{
			Addr:    ":" + strconv.Itoa(config.Port),
			Handler: e,
			TLSConfig: &tls.Config{
				GetCertificate: autoTLSManager.GetCertificate,
				NextProtos:     []string{acme.ALPNProto},
			},
		}
		log.Fatal(s.ListenAndServeTLS("", ""))
	}
}

func healthEndpointSkipper(c *echo.Context) bool {
	if c.Request().URL.Path == "/account/login" {
		return true
	}
	return strings.HasPrefix(c.Path(), "/health")
}

func init() {
	log.SetOutput(os.Stdout)
	log.SetLevel(log.InfoLevel)
}
