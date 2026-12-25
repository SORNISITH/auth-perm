package authperm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// UserDirectory [Interface]: finds users.
type UserDirectory interface {
	FindUserByID(ctx context.Context, id string) (User, error)
	FindUserByEmail(ctx context.Context, email string) (User, error)
	ListUsers(ctx context.Context) ([]User, error)
}

// sqlUserDirectory [Private]: finds users in the auth-api users table.
type sqlUserDirectory struct {
	DB      *sql.DB
	Dialect Dialect
	Table   string
}

// newSQLUserDirectory [Private]: creates a SQL user directory.
func newSQLUserDirectory(db *sql.DB, dialect Dialect, table string) (*sqlUserDirectory, error) {
	if db == nil {
		return nil, errors.New("perm: DB is required for sqlUserDirectory")
	}
	parsedDialect, err := parseDialect(string(dialect))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(table) == "" {
		table = "auth_users"
	}
	if !validTableName.MatchString(table) {
		return nil, errors.New("perm: UsersTable must contain only letters, numbers, and underscores")
	}
	return &sqlUserDirectory{
		DB:      db,
		Dialect: parsedDialect,
		Table:   table,
	}, nil
}

// FindUserByID [Public]: returns the user with this ID.
func (d *sqlUserDirectory) FindUserByID(ctx context.Context, id string) (User, error) {
	query := fmt.Sprintf("SELECT id, email, username FROM %s WHERE id = %s", d.Table, bindParam(d.Dialect, 1))
	var user User
	err := d.DB.QueryRowContext(ctx, query, strings.TrimSpace(id)).Scan(&user.ID, &user.Email, &user.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrUserNotFound
	}
	return user, err
}

// FindUserByEmail [Public]: returns the user with this email.
func (d *sqlUserDirectory) FindUserByEmail(ctx context.Context, email string) (User, error) {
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
func (d *sqlUserDirectory) ListUsers(ctx context.Context) ([]User, error) {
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
