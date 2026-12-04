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
	"testing"

	"github.com/go-playground/validator/v10"
	"github.com/stretchr/testify/assert"
)

func TestServiceType(t *testing.T) {
	admin := Account{Type: "admin"}
	assert.Equal(t, "admin", admin.ServiceType("results"))
	assert.Equal(t, "admin", admin.ServiceType("remote"))
	user := Account{Type: "user", Access: map[string]string{"results": "registration"}}
	assert.Equal(t, "registration", user.ServiceType("results"))
	assert.Equal(t, "", user.ServiceType("remote"))
	none := Account{Type: "user"}
	assert.Equal(t, "", none.ServiceType("results"))
}

func TestValidate(t *testing.T) {
	validate := validator.New()
	good := Account{Name: "Runner", Email: "runner@test.com", Type: "user", Access: map[string]string{"results": "registration", "remote": "paid"}}
	assert.NoError(t, good.Validate(validate))
	for name, account := range map[string]Account{
		"bad type":            {Name: "Runner", Email: "runner@test.com", Type: "paid"},
		"bad email":           {Name: "Runner", Email: "runner", Type: "user"},
		"no name":             {Email: "runner@test.com", Type: "user"},
		"unknown api":         {Name: "Runner", Email: "runner@test.com", Type: "user", Access: map[string]string{"other": "free"}},
		"type not on the api": {Name: "Runner", Email: "runner@test.com", Type: "user", Access: map[string]string{"remote": "registration"}},
	} {
		assert.Error(t, account.Validate(validate), name)
	}
}
