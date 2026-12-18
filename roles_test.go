package authperm_test

import (
	"context"
	"path/filepath"
	"testing"

	"github.com/SORNISITH/auth-perm"
)

func TestStandardRoles(t *testing.T) {
	ctx := context.Background()
	p := authperm.New(authperm.Config{
		Dialect: authperm.SQLite,
		DSN:     filepath.Join(t.TempDir(), "roles.db"),
		Roles:   authperm.StandardRoles("docs"),
	})
	if err := p.InitContext(ctx); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	users := map[string]string{
		"u-view": authperm.RoleViewer, "u-auth": authperm.RoleAuthor, "u-edit": authperm.RoleEditor,
		"u-mod": authperm.RoleModerator, "u-man": authperm.RoleManager, "u-adm": authperm.RoleAdmin,
		"u-aud": authperm.RoleAuditor, "u-root": authperm.RoleSuperAdmin,
	}
	for id, role := range users {
		if err := p.AssignRole(ctx, id, role); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		user, obj, act string
		want           bool
	}{
		{"u-view", "docs", "read", true},
		{"u-view", "docs", "write", false},
		{"u-auth", "docs", "write", true},
		{"u-auth", "docs", "delete", false},
		{"u-edit", "docs", "delete", true},
		{"u-edit", "users", "read", false},
		{"u-mod", "comments", "delete", true},
		{"u-mod", "docs", "write", false},
		{"u-man", "docs", "delete", true},
		{"u-man", "users", "delete", true},
		{"u-man", "perm", "write", false},
		{"u-adm", "perm", "write", true},
		{"u-adm", "docs", "delete", true},
		{"u-adm", "orders", "read", false},
		{"u-aud", "perm", "read", true},
		{"u-aud", "perm", "write", false},
		{"u-root", "orders", "delete", true},
	}
	for _, c := range cases {
		if got := p.Can(c.user, c.obj, c.act); got != c.want {
			t.Errorf("%s %s:%s = %v, want %v", c.user, c.obj, c.act, got, c.want)
		}
	}
	editors, err := p.RoleUsers(ctx, authperm.RoleEditor)
	if err != nil || len(editors) != 1 || editors[0] != "u-edit" {
		t.Fatalf("RoleUsers(editor) = %v, %v", editors, err)
	}
	roles, _ := p.ListRoles(ctx)
	for _, r := range roles {
		if r.Name == authperm.RoleManager && len(r.Inherits) != 2 {
			t.Fatalf("manager inherits = %v", r.Inherits)
		}
	}
}
