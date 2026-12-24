package authperm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/casbin/casbin/v2/model"
	"github.com/casbin/casbin/v2/persist"
	_ "modernc.org/sqlite"
)

var validTableName = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

// RoleRecord stores declared role metadata in SQL.
type RoleRecord struct {
	Name        string
	Description string
	CreatedAt   int64
}

// SQLStore persists Casbin policies and role metadata in a database/sql database.
type SQLStore struct {
	DB         *sql.DB
	Dialect    Dialect
	RulesTable string
	RolesTable string
	ownsDB     bool
}

var (
	_ persist.Adapter      = (*SQLStore)(nil)
	_ persist.BatchAdapter = (*SQLStore)(nil)
)

type ruleRow struct {
	PType string
	V0    string
	V1    string
	V2    string
	V3    string
	V4    string
	V5    string
}

func newSQLStore(db *sql.DB, dialect Dialect, rulesTable, rolesTable string, ownsDB bool) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("perm: DB is required")
	}
	parsedDialect, err := ParseDialect(string(dialect))
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(rulesTable) == "" {
		rulesTable = "perm_rules"
	}
	if strings.TrimSpace(rolesTable) == "" {
		rolesTable = "perm_roles"
	}
	if !validTableName.MatchString(rulesTable) {
		return nil, errors.New("perm: RulesTable must contain only letters, numbers, and underscores")
	}
	if !validTableName.MatchString(rolesTable) {
		return nil, errors.New("perm: RolesTable must contain only letters, numbers, and underscores")
	}
	return &SQLStore{
		DB:         db,
		Dialect:    parsedDialect,
		RulesTable: rulesTable,
		RolesTable: rolesTable,
		ownsDB:     ownsDB,
	}, nil
}

// AutoMigrate creates the Casbin rules and roles tables if they do not exist.
func (s *SQLStore) AutoMigrate(ctx context.Context) error {
	var idCol string
	switch s.Dialect {
	case PostgreSQL:
		idCol = "BIGSERIAL PRIMARY KEY"
	case MySQL:
		idCol = "BIGINT AUTO_INCREMENT PRIMARY KEY"
	default:
		idCol = "INTEGER PRIMARY KEY AUTOINCREMENT"
	}

	rulesQuery := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		id %s,
		ptype VARCHAR(16) NOT NULL DEFAULT '',
		v0 VARCHAR(255) NOT NULL DEFAULT '',
		v1 VARCHAR(255) NOT NULL DEFAULT '',
		v2 VARCHAR(255) NOT NULL DEFAULT '',
		v3 VARCHAR(255) NOT NULL DEFAULT '',
		v4 VARCHAR(255) NOT NULL DEFAULT '',
		v5 VARCHAR(255) NOT NULL DEFAULT ''
	)`, s.RulesTable, idCol)
	if _, err := s.DB.ExecContext(ctx, rulesQuery); err != nil {
		return fmt.Errorf("perm: create %s: %w", s.RulesTable, err)
	}

	rolesQuery := fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		name VARCHAR(64) PRIMARY KEY,
		description VARCHAR(255) NOT NULL DEFAULT '',
		created_at BIGINT NOT NULL DEFAULT 0
	)`, s.RolesTable)
	if _, err := s.DB.ExecContext(ctx, rolesQuery); err != nil {
		return fmt.Errorf("perm: create %s: %w", s.RolesTable, err)
	}
	return nil
}

// Close closes the underlying DB only when opened by auth-perm itself.
func (s *SQLStore) Close() error {
	if s.DB == nil || !s.ownsDB {
		return nil
	}
	return s.DB.Close()
}

// LoadPolicy loads all policy rules from SQL into the Casbin model.
func (s *SQLStore) LoadPolicy(m model.Model) error {
	query := fmt.Sprintf("SELECT ptype, v0, v1, v2, v3, v4, v5 FROM %s ORDER BY id ASC", s.RulesTable)
	rows, err := s.DB.Query(query)
	if err != nil {
		return fmt.Errorf("perm: load policy: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var r ruleRow
		if err := rows.Scan(&r.PType, &r.V0, &r.V1, &r.V2, &r.V3, &r.V4, &r.V5); err != nil {
			return fmt.Errorf("perm: scan policy: %w", err)
		}
		if r.PType == "" {
			continue
		}
		if err := persist.LoadPolicyArray(ruleFields(r), m); err != nil {
			return err
		}
	}
	return rows.Err()
}

// SavePolicy replaces all persisted rules with the current Casbin model rules.
func (s *SQLStore) SavePolicy(m model.Model) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.Exec(fmt.Sprintf("DELETE FROM %s", s.RulesTable)); err != nil {
		return err
	}
	insert := fmt.Sprintf("INSERT INTO %s (ptype, v0, v1, v2, v3, v4, v5) VALUES (%s, %s, %s, %s, %s, %s, %s)",
		s.RulesTable, s.bind(1), s.bind(2), s.bind(3), s.bind(4), s.bind(5), s.bind(6), s.bind(7))

	for _, sec := range []string{"p", "g"} {
		assertions, ok := m[sec]
		if !ok {
			continue
		}
		for ptype, ast := range assertions {
			for _, rule := range ast.Policy {
				row := toRuleRow(ptype, rule)
				if _, err := tx.Exec(insert, row.PType, row.V0, row.V1, row.V2, row.V3, row.V4, row.V5); err != nil {
					return err
				}
			}
		}
	}
	return tx.Commit()
}

// AddPolicy inserts one policy rule into SQL.
func (s *SQLStore) AddPolicy(_ string, ptype string, rule []string) error {
	row := toRuleRow(ptype, rule)
	return s.insertRow(s.DB, row)
}

// AddPolicies inserts multiple policy rules in one transaction.
func (s *SQLStore) AddPolicies(_ string, ptype string, rules [][]string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, rule := range rules {
		if err := s.insertRow(tx, toRuleRow(ptype, rule)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RemovePolicy deletes one matching policy rule from SQL.
func (s *SQLStore) RemovePolicy(_ string, ptype string, rule []string) error {
	row := toRuleRow(ptype, rule)
	return s.deleteRow(s.DB, row)
}

// RemovePolicies deletes multiple matching policy rules in one transaction.
func (s *SQLStore) RemovePolicies(_ string, ptype string, rules [][]string) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for _, rule := range rules {
		if err := s.deleteRow(tx, toRuleRow(ptype, rule)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RemoveFilteredPolicy deletes rules matching the given field filter.
func (s *SQLStore) RemoveFilteredPolicy(_ string, ptype string, fieldIndex int, fieldValues ...string) error {
	cols := []string{"v0", "v1", "v2", "v3", "v4", "v5"}
	clauses := []string{fmt.Sprintf("ptype = %s", s.bind(1))}
	args := []any{ptype}
	idx := 2
	for i, val := range fieldValues {
		pos := fieldIndex + i
		if pos < 0 || pos >= len(cols) || val == "" {
			continue
		}
		clauses = append(clauses, fmt.Sprintf("%s = %s", cols[pos], s.bind(idx)))
		args = append(args, val)
		idx++
	}
	query := fmt.Sprintf("DELETE FROM %s WHERE %s", s.RulesTable, strings.Join(clauses, " AND "))
	_, err := s.DB.Exec(query, args...)
	return err
}

// UpsertRole inserts or updates a role record in perm_roles.
func (s *SQLStore) UpsertRole(ctx context.Context, name, description string) error {
	now := time.Now().Unix()
	updateQuery := fmt.Sprintf("UPDATE %s SET description = %s WHERE name = %s", s.RolesTable, s.bind(1), s.bind(2))
	res, err := s.DB.ExecContext(ctx, updateQuery, description, name)
	if err != nil {
		return err
	}
	if affected, err := res.RowsAffected(); err == nil && affected > 0 {
		return nil
	}
	// MySQL reports 0 rows when the description did not change.
	var count int
	countQuery := fmt.Sprintf("SELECT COUNT(*) FROM %s WHERE name = %s", s.RolesTable, s.bind(1))
	if err := s.DB.QueryRowContext(ctx, countQuery, name).Scan(&count); err != nil || count > 0 {
		return err
	}
	insertQuery := fmt.Sprintf("INSERT INTO %s (name, description, created_at) VALUES (%s, %s, %s)",
		s.RolesTable, s.bind(1), s.bind(2), s.bind(3))
	_, err = s.DB.ExecContext(ctx, insertQuery, name, description, now)
	return err
}

// DeleteRoleRecord removes a role record from perm_roles.
func (s *SQLStore) DeleteRoleRecord(ctx context.Context, name string) error {
	query := fmt.Sprintf("DELETE FROM %s WHERE name = %s", s.RolesTable, s.bind(1))
	_, err := s.DB.ExecContext(ctx, query, name)
	return err
}

// ListRoleRecords lists all stored role records ordered by name.
func (s *SQLStore) ListRoleRecords(ctx context.Context) ([]RoleRecord, error) {
	query := fmt.Sprintf("SELECT name, description, created_at FROM %s ORDER BY name ASC", s.RolesTable)
	rows, err := s.DB.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var roles []RoleRecord
	for rows.Next() {
		var r RoleRecord
		if err := rows.Scan(&r.Name, &r.Description, &r.CreatedAt); err != nil {
			return nil, err
		}
		roles = append(roles, r)
	}
	return roles, rows.Err()
}

type sqlExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
}

func (s *SQLStore) insertRow(ex sqlExecer, row ruleRow) error {
	query := fmt.Sprintf("INSERT INTO %s (ptype, v0, v1, v2, v3, v4, v5) VALUES (%s, %s, %s, %s, %s, %s, %s)",
		s.RulesTable, s.bind(1), s.bind(2), s.bind(3), s.bind(4), s.bind(5), s.bind(6), s.bind(7))
	_, err := ex.Exec(query, row.PType, row.V0, row.V1, row.V2, row.V3, row.V4, row.V5)
	return err
}

func (s *SQLStore) deleteRow(ex sqlExecer, row ruleRow) error {
	query := fmt.Sprintf("DELETE FROM %s WHERE ptype = %s AND v0 = %s AND v1 = %s AND v2 = %s AND v3 = %s AND v4 = %s AND v5 = %s",
		s.RulesTable, s.bind(1), s.bind(2), s.bind(3), s.bind(4), s.bind(5), s.bind(6), s.bind(7))
	_, err := ex.Exec(query, row.PType, row.V0, row.V1, row.V2, row.V3, row.V4, row.V5)
	return err
}

func (s *SQLStore) bind(n int) string {
	return bindParam(s.Dialect, n)
}

func bindParam(dialect Dialect, n int) string {
	if dialect == PostgreSQL {
		return fmt.Sprintf("$%d", n)
	}
	return "?"
}

func toRuleRow(ptype string, rule []string) ruleRow {
	row := ruleRow{PType: ptype}
	vals := []*string{&row.V0, &row.V1, &row.V2, &row.V3, &row.V4, &row.V5}
	for i := 0; i < len(rule) && i < len(vals); i++ {
		*vals[i] = rule[i]
	}
	return row
}

func ruleFields(r ruleRow) []string {
	fields := []string{r.PType, r.V0, r.V1, r.V2, r.V3, r.V4, r.V5}
	end := len(fields)
	for end > 1 && fields[end-1] == "" {
		end--
	}
	return fields[:end]
}

func sqlitePragmas(dsn string) string {
	if strings.Contains(dsn, "_pragma=busy_timeout") {
		return dsn
	}
	separator := "?"
	if strings.Contains(dsn, "?") {
		separator = "&"
	}
	return dsn + separator + "_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate"
}
