package authperm_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/SORNISITH/auth-api/database/sqlstore"
	"github.com/SORNISITH/auth-perm"
)

func TestConfigRolesAndAdmins(t *testing.T) {
	ctx := context.Background()
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "seed.db")})
	if err := store.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	u, err := store.CreateUser(ctx, "root@example.com", "root", []byte("hash"))
	if err != nil {
		t.Fatal(err)
	}
	perms := authperm.New(authperm.Config{
		DB: store.DB, Dialect: authperm.SQLite,
		Roles: []authperm.Role{
			{Name: "admin", Permissions: []authperm.Permission{{Object: "*", Action: "*"}}},
			{Name: "viewer", Permissions: []authperm.Permission{{Object: "docs", Action: "read"}}},
		},
		Admins: []string{"ROOT@example.com", "missing@example.com"},
	})
	if err := perms.InitContext(ctx); err != nil {
		t.Fatal(err)
	}
	if !perms.Can(u.ID, "anything", "delete") {
		t.Fatal("admin not assigned from Config.Admins")
	}
	if !perms.Can("viewer", "docs", "read") || perms.Can("viewer", "docs", "write") {
		t.Fatal("viewer role not seeded correctly")
	}
}
