package authperm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
)

// UserDirectory [Interface]: finds users.
type UserDirectory interface {
	FindUserByID(ctx context.Context, id string) (User, error)
	FindUserByEmail(ctx context.Context, email string) (User, error)
	ListUsers(ctx context.Context) ([]User, error)
}

// AuthUserStore [Interface]: user lookup methods of an auth-api store.
type AuthUserStore interface {
	FindUserByID(ctx context.Context, id string) (authapi.User, error)
	FindUserByEmail(ctx context.Context, email string) (authapi.User, error)
	ListUsers(ctx context.Context) ([]authapi.User, error)
}

// SQLUserDirectory [Public]: finds users in the auth-api users table.
type SQLUserDirectory struct {
	DB      *sql.DB
	Dialect Dialect
	Table   string
}

// NewSQLUserDirectory [Public]: creates a SQL user directory.
func NewSQLUserDirectory(db *sql.DB, dialect Dialect, table string) (*SQLUserDirectory, error) {
	if db == nil {
		return nil, errors.New("perm: DB is required for SQLUserDirectory")
	}
	parsedDialect, err := ParseDialect(string(dialect))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(table) == "" {
		table = "auth_users"
	}
	if !validTableName.MatchString(table) {
		return nil, errors.New("perm: UsersTable must contain only letters, numbers, and underscores")
	}
	return &SQLUserDirectory{
		DB:      db,
		Dialect: parsedDialect,
		Table:   table,
	}, nil
}

// FindUserByID [Public]: returns the user with this ID.
func (d *SQLUserDirectory) FindUserByID(ctx context.Context, id string) (User, error) {
	query := fmt.Sprintf("SELECT id, email, username FROM %s WHERE id = %s", d.Table, bindParam(d.Dialect, 1))
	var user User
	err := d.DB.QueryRowContext(ctx, query, strings.TrimSpace(id)).Scan(&user.ID, &user.Email, &user.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	return user, err
}

// FindUserByEmail [Public]: returns the user with this email.
func (d *SQLUserDirectory) FindUserByEmail(ctx context.Context, email string) (User, error) {
	normalized := strings.ToLower(strings.TrimSpace(email))
	query := fmt.Sprintf("SELECT id, email, username FROM %s WHERE email = %s", d.Table, bindParam(d.Dialect, 1))
	var user User
	err := d.DB.QueryRowContext(ctx, query, normalized).Scan(&user.ID, &user.Email, &user.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	return user, err
}

// ListUsers [Public]: returns all users.
func (d *SQLUserDirectory) ListUsers(ctx context.Context) ([]User, error) {
	query := fmt.Sprintf("SELECT id, email, username FROM %s ORDER BY email ASC", d.Table)
	rows, err := d.DB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.Email, &u.Username); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

// authStoreAdapter [Private]: turns an auth-api store into a UserDirectory.
type authStoreAdapter struct {
	store AuthUserStore
}

// NewAuthStoreDirectory [Public]: creates a UserDirectory from an auth-api store.
func NewAuthStoreDirectory(store AuthUserStore) UserDirectory {
	if store == nil {
		return nil
	}
	return &authStoreAdapter{store: store}
}

// FindUserByID [Public]: returns the user with this ID.
func (a *authStoreAdapter) FindUserByID(ctx context.Context, id string) (User, error) {
	u, err := a.store.FindUserByID(ctx, id)
	if errors.Is(err, authapi.ErrUserNotFound) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, err
	}
	return User{ID: u.ID, Email: u.Email, Username: u.Username}, nil
}

// FindUserByEmail [Public]: returns the user with this email.
func (a *authStoreAdapter) FindUserByEmail(ctx context.Context, email string) (User, error) {
	u, err := a.store.FindUserByEmail(ctx, strings.ToLower(strings.TrimSpace(email)))
	if errors.Is(err, authapi.ErrUserNotFound) {
		return User{}, ErrUserNotFound
	}
	if err != nil {
		return User{}, err
	}
	return User{ID: u.ID, Email: u.Email, Username: u.Username}, nil
}

// ListUsers [Public]: returns all users.
func (a *authStoreAdapter) ListUsers(ctx context.Context) ([]User, error) {
	raw, err := a.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	users := make([]User, 0, len(raw))
	for _, u := range raw {
		users = append(users, User{ID: u.ID, Email: u.Email, Username: u.Username})
	}
	return users, nil
}
