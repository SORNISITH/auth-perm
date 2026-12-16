package authperm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
)

// UserDirectory reads user records from auth-api's store or database table.
type UserDirectory interface {
	FindUserByID(ctx context.Context, id string) (User, error)
	FindUserByEmail(ctx context.Context, email string) (User, error)
	ListUsers(ctx context.Context) ([]User, error)
}

// AuthUserStore matches the user lookup/listing methods exposed by auth-api's sqlstore.Store.
type AuthUserStore interface {
	FindUserByID(ctx context.Context, id string) (authapi.User, error)
	FindUserByEmail(ctx context.Context, email string) (authapi.User, error)
	ListUsers(ctx context.Context) ([]authapi.User, error)
}

// SQLUserDirectory reads user accounts directly from auth-api's SQL users table.
type SQLUserDirectory struct {
	DB      *sql.DB
	Dialect Dialect
	Table   string
}

// NewSQLUserDirectory creates a UserDirectory backed by auth-api's SQL table (default "auth_users").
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

// FindUserByID looks up a user by ID in auth-api's users table.
func (d *SQLUserDirectory) FindUserByID(ctx context.Context, id string) (User, error) {
	query := fmt.Sprintf("SELECT id, email, username FROM %s WHERE id = %s", d.Table, bindParam(d.Dialect, 1))
	var user User
	err := d.DB.QueryRowContext(ctx, query, strings.TrimSpace(id)).Scan(&user.ID, &user.Email, &user.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	return user, err
}

// FindUserByEmail looks up a user by email in auth-api's users table.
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

// ListUsers returns all users in auth-api's users table ordered by email.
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

type authStoreAdapter struct {
	store AuthUserStore
}

// NewAuthStoreDirectory adapts an auth-api store (such as sqlstore.Store) to UserDirectory.
func NewAuthStoreDirectory(store AuthUserStore) UserDirectory {
	if store == nil {
		return nil
	}
	return &authStoreAdapter{store: store}
}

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
