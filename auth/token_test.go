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
	"chronokeep/accounts/types"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
)

func testKey(t *testing.T) ed25519.PrivateKey {
	encoded, err := NewSigningKey()
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	key, err := ParseSigningKey(encoded)
	if !assert.NoError(t, err) {
		t.FailNow()
	}
	return key
}

func TestParseSigningKey(t *testing.T) {
	_, err := ParseSigningKey("not base64!")
	assert.Error(t, err)
	_, err = ParseSigningKey("c2hvcnQ=")
	assert.Error(t, err, "too short")
	encoded, err := NewSigningKey()
	assert.NoError(t, err)
	first, err := ParseSigningKey(encoded)
	assert.NoError(t, err)
	second, err := ParseSigningKey(encoded + "\n")
	assert.NoError(t, err, "trailing newline")
	assert.True(t, first.Equal(second), "same key from the same seed")
}

func TestAccessTokenRoundTrip(t *testing.T) {
	key := testKey(t)
	account := types.Account{
		Identifier: 42,
		Email:      "runner@test.com",
		Type:       "user",
		Access:     map[string]string{"results": "paid"},
	}
	token, err := CreateAccessToken(key, account, "session-1", time.Now())
	if !assert.NoError(t, err) {
		return
	}
	claims, err := ParseAccessToken(key.Public().(ed25519.PublicKey), token)
	if !assert.NoError(t, err) {
		return
	}
	id, err := claims.AccountIdentifier()
	assert.NoError(t, err)
	assert.Equal(t, int64(42), id)
	assert.Equal(t, "runner@test.com", claims.Email)
	assert.Equal(t, "session-1", claims.Session)
	assert.Equal(t, "user", claims.Type)
	assert.Equal(t, "paid", claims.Access["results"])
}

func TestAccessTokenRefused(t *testing.T) {
	key := testKey(t)
	public := key.Public().(ed25519.PublicKey)
	account := types.Account{Identifier: 1, Email: "runner@test.com", Type: "user"}

	expired, err := CreateAccessToken(key, account, "session", time.Now().Add(-AccessWindow-time.Minute))
	assert.NoError(t, err)
	other := testKey(t)
	wrongKey, err := CreateAccessToken(other, account, "session", time.Now())
	assert.NoError(t, err)
	noSession, err := CreateAccessToken(key, account, "", time.Now())
	assert.NoError(t, err)
	good, err := CreateAccessToken(key, account, "session", time.Now())
	assert.NoError(t, err)
	parts := strings.Split(good, ".")
	tampered := parts[0] + "." + parts[1] + "x." + parts[2]
	hmac, err := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub": "1", "sid": "session", "iss": Issuer, "exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString([]byte(strings.Repeat("k", 32)))
	assert.NoError(t, err)
	none, err := jwt.NewWithClaims(jwt.SigningMethodNone, jwt.MapClaims{
		"sub": "1", "sid": "session", "iss": Issuer, "exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(jwt.UnsafeAllowNoneSignatureType)
	assert.NoError(t, err)
	otherIssuer, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"sub": "1", "sid": "session", "iss": "someone-else", "exp": time.Now().Add(time.Hour).Unix(),
	}).SignedString(key)
	assert.NoError(t, err)
	noExpiry, err := jwt.NewWithClaims(jwt.SigningMethodEdDSA, jwt.MapClaims{
		"sub": "1", "sid": "session", "iss": Issuer,
	}).SignedString(key)
	assert.NoError(t, err)

	for name, token := range map[string]string{
		"expired":       expired,
		"wrong key":     wrongKey,
		"no session":    noSession,
		"tampered":      tampered,
		"hmac":          hmac,
		"alg none":      none,
		"other issuer":  otherIssuer,
		"no expiration": noExpiry,
		"empty":         "",
		"garbage":       "a.b.c",
	} {
		claims, err := ParseAccessToken(public, token)
		assert.Error(t, err, name)
		assert.Nil(t, claims, name)
	}
}

func TestRefreshTokens(t *testing.T) {
	first, err := NewRefreshToken()
	assert.NoError(t, err)
	second, err := NewRefreshToken()
	assert.NoError(t, err)
	assert.NotEqual(t, first, second)
	assert.Equal(t, HashRefreshToken(first), HashRefreshToken(first))
	assert.NotEqual(t, HashRefreshToken(first), HashRefreshToken(second))
	assert.NotContains(t, HashRefreshToken(first), first)
	id, err := NewSessionID()
	assert.NoError(t, err)
	assert.Len(t, id, 32)
}
