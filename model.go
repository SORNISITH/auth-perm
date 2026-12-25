// Package authperm:
//
//	perms := authperm.New(authperm.Config{Router: r, Auth: auth, DB: db, Dialect: dialect, Roles: authperm.StandardRoles()})
//	err := perms.Init()
//	r.GET("/api/posts", perms.RequireAccess("posts"), h)
//
// Routes: /api/perm/me /check /roles /policies /users /users/:id/roles /ui
// Custom: Config{Roles, DefaultRole, GuestRole, OwnerRole, Prefix, ModelText, Users, OnUnauthorized, OnForbidden}
package authperm

import (
	"errors"
	"fmt"
	"strings"
)

// Dialect [Public]: SQL database type.
type Dialect = string

const (
	SQLite     Dialect = "sqlite"
	MySQL      Dialect = "mysql"
	PostgreSQL Dialect = "postgres"
)

// defaultModelText [Private]: default Casbin model.
const defaultModelText = `
[request_definition]
r = sub, obj, act

[policy_definition]
p = sub, obj, act

[role_definition]
g = _, _

[policy_effect]
e = some(where (p.eft == allow))

[matchers]
m = g(r.sub, p.sub) && (keyMatch2(r.obj, p.obj) || r.obj == p.obj || p.obj == "*") && (r.act == p.act || p.act == "*")
`

var (
	ErrUserNotFound = errors.New("perm: user not found")
	ErrRoleRequired = errors.New("perm: role name is required")
	ErrInvalidInput = errors.New("perm: invalid input")
)

// Permission [Public]: an object and an allowed action.
type Permission struct {
	Object string `json:"object"`
	Action string `json:"action"`
}

// Role [Public]: a role with its permissions.
type Role struct {
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	Permissions []Permission `json:"permissions,omitempty"`
	// Inherits: []string{"viewer"} -> gets all viewer permissions
	Inherits []string `json:"inherits,omitempty"`
}

// User [Public]: a signed-in user.
type User struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	Username string `json:"username"`
}

// UserSummary [Public]: a user with their roles and permissions.
type UserSummary struct {
	User
	Roles       []string     `json:"roles"`
	Permissions []Permission `json:"permissions,omitempty"`
}

// parseDialect [Private]: checks a dialect name, empty means SQLite.
func parseDialect(raw string) (Dialect, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "sqlite", "sqlite3":
		return SQLite, nil
	case "mysql", "mariadb":
		return MySQL, nil
	case "postgres", "postgresql", "pg":
		return PostgreSQL, nil
	default:
		return "", fmt.Errorf("perm: unsupported dialect %q", raw)
	}
}
