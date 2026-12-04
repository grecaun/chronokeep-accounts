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

package auth

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"chronokeep/accounts/types"

	"github.com/golang-jwt/jwt/v5"
)

const (
	// AccessWindow is how long an access token works.
	AccessWindow = time.Minute * 15
	// RefreshWindow is how long a refresh token works if it isn't used.
	RefreshWindow = time.Hour * 24 * 7
	// Issuer is put in every access token, and tokens from anyone else are refused.
	Issuer = "chronokeep-accounts"
)

// AccessClaims is what an access token says about the account it was given to. It holds everything
// another API needs to check a token itself, without asking this one.
type AccessClaims struct {
	Email   string            `json:"email"`
	Session string            `json:"sid"`
	Type    string            `json:"type"`
	Access  map[string]string `json:"access"`
	jwt.RegisteredClaims
}

// AccountIdentifier returns the account id stored in the token's subject.
func (c *AccessClaims) AccountIdentifier() (int64, error) {
	id, err := strconv.ParseInt(c.Subject, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid subject in token: %v", err)
	}
	return id, nil
}

// NewSigningKey makes a new key for signing access tokens, encoded the way SIGNING_KEY expects it.
func NewSigningKey() (string, error) {
	seed := make([]byte, ed25519.SeedSize)
	_, err := rand.Read(seed)
	if err != nil {
		return "", fmt.Errorf("unable to make signing key: %v", err)
	}
	return base64.StdEncoding.EncodeToString(seed), nil
}

// ParseSigningKey reads the base64 encoded key SIGNING_KEY holds.
func ParseSigningKey(encoded string) (ed25519.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("signing key is not base64: %v", err)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("signing key is %v bytes, expected %v", len(seed), ed25519.SeedSize)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// CreateAccessToken makes a signed access token for an account's session.
func CreateAccessToken(key ed25519.PrivateKey, account types.Account, session string, now time.Time) (string, error) {
	claims := AccessClaims{
		Email:   account.Email,
		Session: session,
		Type:    account.Type,
		Access:  account.Access,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    Issuer,
			Subject:   strconv.FormatInt(account.Identifier, 10),
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(AccessWindow)),
		},
	}
	token, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims).SignedString(key)
	if err != nil {
		return "", fmt.Errorf("unable to sign access token: %v", err)
	}
	return token, nil
}

// ParseAccessToken checks an access token's signature, issuer and expiration and returns what it
// says. It doesn't check whether the session is still open; only the database knows that.
func ParseAccessToken(key ed25519.PublicKey, token string) (*AccessClaims, error) {
	claims := &AccessClaims{}
	parsed, err := jwt.ParseWithClaims(
		token,
		claims,
		func(t *jwt.Token) (interface{}, error) {
			return key, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(Issuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil {
		return nil, err
	}
	if !parsed.Valid {
		return nil, errors.New("token is not valid")
	}
	if claims.Session == "" {
		return nil, errors.New("session not set in token")
	}
	return claims, nil
}

// NewRefreshToken makes a random refresh token. It isn't a JWT, since only this API ever reads it.
func NewRefreshToken() (string, error) {
	value := make([]byte, 32)
	_, err := rand.Read(value)
	if err != nil {
		return "", fmt.Errorf("unable to make refresh token: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

// HashRefreshToken is how a refresh token is stored, so the database never holds one that works.
func HashRefreshToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// NewSessionID makes a random id for a session.
func NewSessionID() (string, error) {
	value := make([]byte, 16)
	_, err := rand.Read(value)
	if err != nil {
		return "", fmt.Errorf("unable to make session id: %v", err)
	}
	return hex.EncodeToString(value), nil
}
