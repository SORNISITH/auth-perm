// Package authperm:
//
//	perms := authperm.New(authperm.Config{Router: r, Auth: auth, DB: db, Dialect: dialect,
//		Roles: authperm.StandardRoles(), DefaultRole: authperm.RoleUser, GuestRole: authperm.RoleGuest,
//		Admins: []string{"root@x.com"}, AdminRole: authperm.RoleRoot})
//	r.Use(perms.KeepAdmins())
//	err := perms.Init()
//	r.GET("/api/posts", perms.RequireAccess("posts"), h)
//	r.PUT("/api/posts/:id", perms.RequireOwner("posts", ownerOf), h)
//
// Routes: /api/perm/me /check /roles /policies /users /users/:id/roles
// Custom: Config{Roles, DefaultRole, GuestRole, OwnerRole, Prefix, ModelText, Users, OnUnauthorized, OnForbidden}
package authperm

import (
	"errors"
	"fmt"
	"strings"
)

// Dialect identifies the SQL database backend. It aliases string so modules
// sharing a database connection can pass the selected dialect directly.
type Dialect = string

const (
	SQLite     Dialect = "sqlite"
	MySQL      Dialect = "mysql"
	PostgreSQL Dialect = "postgres"
)

// DefaultModelText is the built-in Casbin RBAC model supporting role hierarchy,
// keyMatch2 path matching, and wildcard object/action policies.
const DefaultModelText = `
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

// Permission pairs a resource/object with an allowed action (e.g. read, write).
type Permission struct {
	Object string `json:"object"`
	Action string `json:"action"`
}

// Role represents a named role, its description, and its granted permissions.
type Role struct {
	Name        string       `json:"name"`
	Description string       `json:"description,omitempty"`
	Permissions []Permission `json:"permissions,omitempty"`
	// Inherits: []string{"viewer"} -> gets all viewer permissions
	Inherits []string `json:"inherits,omitempty"`
}

// User represents the non-sensitive user identity resolved from auth-api or its users table.
type User struct {
	ID       string `json:"id"`
	Email    string `json:"email"`
	Username string `json:"username"`
}

// UserSummary combines an auth user with their assigned roles and effective permissions.
type UserSummary struct {
	User
	Roles       []string     `json:"roles"`
	Permissions []Permission `json:"permissions,omitempty"`
}

// ParseDialect normalizes a database dialect name. Empty defaults to SQLite.
func ParseDialect(raw string) (Dialect, error) {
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
