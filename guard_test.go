package authperm_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SORNISITH/auth-perm"
	"github.com/gin-gonic/gin"
)

func TestRootStrongerThanAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	p := authperm.New(authperm.Config{
		Router: r, Auth: headerAuth{}, Dialect: authperm.SQLite,
		DSN: filepath.Join(t.TempDir(), "guard.db"), Roles: authperm.StandardRoles(),
	})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	_ = p.AssignRole(ctx, "r1", authperm.RoleRoot)
	_ = p.AssignRole(ctx, "a1", authperm.RoleAdmin)
	_ = p.AssignRole(ctx, "a2", authperm.RoleAdmin)

	call := func(user, method, path, body string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-User", user)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w.Code
	}
	for _, c := range []struct {
		user, method, path, body string
		want                     int
	}{
		{"a1", "POST", "/api/perm/roles", `{"name":"editor","inherits":["user"],"permissions":[{"object":"posts","action":"edit"}]}`, 201},
		{"a1", "POST", "/api/perm/roles", `{"name":"boss","inherits":["admin"]}`, 403},
		{"a1", "POST", "/api/perm/roles", `{"name":"boss","permissions":[{"object":"*","action":"*"}]}`, 403},
		{"a1", "POST", "/api/perm/roles", `{"name":"boss","permissions":[{"object":"perm","action":"manage"}]}`, 403},
		{"a1", "POST", "/api/perm/roles", `{"name":"user","permissions":[{"object":"x","action":"edit"}]}`, 403},
		{"a1", "DELETE", "/api/perm/roles/guest", "", 403},
		{"a1", "DELETE", "/api/perm/roles/editor", "", 200},
		{"a1", "POST", "/api/perm/users/u1/roles", `{"role":"admin"}`, 403},
		{"a1", "POST", "/api/perm/users/u1/roles", `{"role":"root"}`, 403},
		{"a1", "DELETE", "/api/perm/users/a2/roles/admin", "", 403},
		{"a1", "DELETE", "/api/perm/users/r1/roles/root", "", 403},
		{"a1", "POST", "/api/perm/policies", `{"subject":"r1","object":"x","action":"view"}`, 403},
		{"a1", "POST", "/api/perm/policies", `{"subject":"guest","object":"x","action":"edit"}`, 403},
		{"r1", "POST", "/api/perm/users/u1/roles", `{"role":"admin"}`, 200},
		{"r1", "DELETE", "/api/perm/users/u1/roles/admin", "", 200},
		{"r1", "POST", "/api/perm/roles", `{"name":"boss","inherits":["admin"]}`, 201},
		{"r1", "POST", "/api/perm/policies", `{"subject":"guest","object":"x","action":"edit"}`, 201},
		{"u1", "GET", "/api/perm/roles", "", 403},
	} {
		if got := call(c.user, c.method, c.path, c.body); got != c.want {
			t.Errorf("%s %s %s %s = %d, want %d", c.user, c.method, c.path, c.body, got, c.want)
		}
	}
	if !p.IsRoot("r1") || p.IsRoot("a1") {
		t.Fatal("IsRoot wrong")
	}
}

func TestRootRolePermanent(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	p := authperm.New(authperm.Config{
		Router: r, Auth: headerAuth{}, Dialect: authperm.SQLite,
		DSN: filepath.Join(t.TempDir(), "perm.db"), Roles: authperm.StandardRoles(),
	})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	_ = p.AssignRole(context.Background(), "r1", authperm.RoleRoot)
	for _, c := range []struct{ method, path, body string }{
		{"DELETE", "/api/perm/roles/root", ""},
		{"DELETE", "/api/perm/policies", `{"subject":"root","object":"*","action":"*"}`},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("X-User", "r1")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != 403 {
			t.Errorf("%s %s = %d, want 403", c.method, c.path, w.Code)
		}
	}
	if !p.Can("r1", "anything", "x") {
		t.Fatal("root lost power")
	}
}
