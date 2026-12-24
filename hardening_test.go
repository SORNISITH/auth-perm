package authperm_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-api/database/sqlstore"
	"github.com/SORNISITH/auth-perm"
	"github.com/gin-gonic/gin"
)

func TestRestartKeepsRuntimeRules(t *testing.T) {
	ctx := context.Background()
	cfg := authperm.Config{Dialect: authperm.SQLite, DSN: filepath.Join(t.TempDir(), "p.db"), Roles: authperm.StandardRoles()}
	p := authperm.New(cfg)
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	_ = p.Revoke(ctx, "guest", "*", "view")
	for _, obj := range []string{"a,b", `a"b`, "#c"} {
		if err := p.Grant(ctx, "helper", obj, "view"); err != nil {
			t.Fatal(err)
		}
	}
	_ = p.Close()

	p = authperm.New(cfg)
	if err := p.Init(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	defer p.Close()
	if p.Can("guest", "notes", "view") {
		t.Fatal("revoked permission came back")
	}
	for _, obj := range []string{"a,b", `a"b`, "#c"} {
		if !p.Can("helper", obj, "view") {
			t.Fatalf("lost rule for %q", obj)
		}
	}
	if !p.Can("user", "notes", "create") {
		t.Fatal("standard roles lost")
	}
}

func TestAdminCannotReachRoot(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "r.db")})
	if err := store.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	users := &memUsers{users: map[string]authapi.User{"a1": {ID: "a1"}, "u1": {ID: "u1"}}}
	r := gin.New()
	p := authperm.New(authperm.Config{
		Router: r, Auth: headerAuth{}, UserAdmin: users, DB: store.DB, Dialect: authperm.SQLite,
		Roles: authperm.StandardRoles(), Admins: []string{"root@x.com"}, AdminRole: authperm.RoleRoot,
	})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	_ = p.AssignRole(ctx, "r1", authperm.RoleRoot)
	_ = p.AssignRole(ctx, "a1", authperm.RoleAdmin)
	_ = p.Seed(ctx, authperm.Role{Name: "ops", Inherits: []string{authperm.RoleRoot}}, authperm.Role{Name: "editor"},
		authperm.Role{Name: "super", Permissions: []authperm.Permission{{Object: "*", Action: "*"}}})
	_ = p.AssignRole(ctx, "s1", "super")
	for _, c := range []struct {
		user, method, path, body string
		want                     int
	}{
		{"a1", "POST", "/api/perm/users/a1/roles", `{"role":"ops"}`, 403},
		{"a1", "POST", "/api/perm/users/u1/roles", `{"role":"editor"}`, 200},
		{"a1", "POST", "/api/perm/roles", `{"name":"x","inherits":["ops"]}`, 403},
		{"a1", "POST", "/api/perm/users/a1/roles", `{"role":"super"}`, 403},
		{"a1", "POST", "/api/perm/roles", `{"name":"x","inherits":["super"]}`, 403},
		{"a1", "PUT", "/api/perm/users/s1/password", `{"password":"password1"}`, 403},
		{"r1", "POST", "/api/perm/users/u1/roles", `{"role":"super"}`, 200},
		{"a1", "POST", "/api/perm/users/u1/roles", `{"role":"edittor"}`, 400},
		{"a1", "POST", "/api/perm/users", `{"email":"n@x.com","username":"new","password":"password1","roles":["edittor"]}`, 400},
		{"a1", "PATCH", "/api/perm/users/a1", `{"email":"Root@x.com","username":"me"}`, 403},
		{"a1", "POST", "/api/perm/users", `{"email":"root@x.com","username":"root","password":"password1"}`, 403},
		{"r1", "POST", "/api/perm/users", `{"email":"root@x.com","username":"root","password":"password1"}`, 201},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("X-User", c.user)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s %s %s %s = %d, want %d (%s)", c.user, c.method, c.path, c.body, w.Code, c.want, w.Body)
		}
	}
}
