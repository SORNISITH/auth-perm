package authperm_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-perm"
	"github.com/gin-gonic/gin"
)

type headerAuth struct{}

func (headerAuth) CurrentUser(c *gin.Context) (authapi.User, bool) {
	id := c.GetHeader("X-User")
	return authapi.User{ID: id}, id != ""
}
func (headerAuth) InjectUser() gin.HandlerFunc  { return func(c *gin.Context) { c.Next() } }
func (headerAuth) RequireAuth() gin.HandlerFunc { return func(c *gin.Context) { c.Next() } }

func newStandard(t *testing.T) *authperm.Module {
	t.Helper()
	p := authperm.New(authperm.Config{
		Auth:        headerAuth{},
		Dialect:     authperm.SQLite,
		DSN:         filepath.Join(t.TempDir(), "roles.db"),
		Roles:       authperm.StandardRoles(),
		DefaultRole: authperm.RoleUser,
		GuestRole:   authperm.RoleGuest,
	})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	ctx := context.Background()
	for id, role := range map[string]string{"u-root": authperm.RoleRoot, "u-admin": authperm.RoleAdmin} {
		if err := p.AssignRole(ctx, id, role); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestStandardRoles(t *testing.T) {
	p := newStandard(t)
	cases := []struct {
		user, owner, obj, act string
		want                  bool
	}{
		{"u-plain", "", "posts", "view", true},
		{"u-plain", "", "posts", "create", true},
		{"u-plain", "", "posts", "edit", false},
		{"u-plain", "someone", "posts", "delete", false},
		{"u-plain", "u-plain", "posts", "edit", true},
		{"u-plain", "u-plain", "posts", "delete", true},
		{"u-plain", "", "perm", "manage", false},
		{"u-admin", "someone", "posts", "delete", true},
		{"u-admin", "", "perm", "manage", true},
		{"u-admin", "", "system", "shutdown", false},
		{"u-root", "", "system", "shutdown", true},
	}
	for _, c := range cases {
		if got := p.CanOwn(c.user, c.owner, c.obj, c.act); got != c.want {
			t.Errorf("%s owner=%q %s:%s = %v, want %v", c.user, c.owner, c.obj, c.act, got, c.want)
		}
	}
}

func TestOwnerAndGuestMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	p := newStandard(t)
	owners := map[string]string{"1": "alice"}
	ok := func(c *gin.Context) { c.Status(http.StatusOK) }
	r := gin.New()
	r.GET("/posts/:id", p.RequireAccess("posts"), ok)
	r.POST("/posts", p.RequireAccess("posts"), ok)
	r.PUT("/posts/:id", p.RequireOwner("posts", func(c *gin.Context) (string, error) { return owners[c.Param("id")], nil }), ok)
	r.DELETE("/posts/:id", p.RequireOwner("posts", func(c *gin.Context) (string, error) { return owners[c.Param("id")], nil }), ok)
	r.GET("/api/perm/users", p.Require("perm", authperm.ActManage), ok)

	for _, c := range []struct {
		method, path, user string
		want               int
	}{
		{"GET", "/posts/1", "", 200},
		{"POST", "/posts", "", 401},
		{"POST", "/posts", "bob", 200},
		{"PUT", "/posts/1", "alice", 200},
		{"PUT", "/posts/1", "bob", 403},
		{"DELETE", "/posts/1", "bob", 403},
		{"DELETE", "/posts/1", "alice", 200},
		{"DELETE", "/posts/1", "u-admin", 200},
		{"GET", "/api/perm/users", "bob", 403},
		{"GET", "/api/perm/users", "", 401},
		{"GET", "/api/perm/users", "u-admin", 200},
	} {
		req := httptest.NewRequest(c.method, c.path, nil)
		if c.user != "" {
			req.Header.Set("X-User", c.user)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s %s as %q = %d, want %d", c.method, c.path, c.user, w.Code, c.want)
		}
	}
}

func TestLegacyReadWriteMigrated(t *testing.T) {
	ctx := context.Background()
	dsn := filepath.Join(t.TempDir(), "legacy.db")
	p1 := authperm.New(authperm.Config{Dialect: authperm.SQLite, DSN: dsn})
	if err := p1.Init(); err != nil {
		t.Fatal(err)
	}
	if _, err := p1.Enforcer().AddPolicy("old", "docs", "write"); err != nil {
		t.Fatal(err)
	}
	_ = p1.Close()
	p2 := authperm.New(authperm.Config{Dialect: authperm.SQLite, DSN: dsn})
	if err := p2.Init(); err != nil {
		t.Fatal(err)
	}
	defer p2.Close()
	perms, _ := p2.RolePermissions(ctx, "old")
	if len(perms) != 2 || !p2.Can("old", "docs", "create") || !p2.Can("old", "docs", "edit") {
		t.Fatalf("write not migrated: %+v", perms)
	}
}

func TestCreateRoleHTTPInherits(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	p := authperm.New(authperm.Config{
		Router: r, Auth: headerAuth{}, Dialect: authperm.SQLite,
		DSN: filepath.Join(t.TempDir(), "http.db"), Roles: authperm.StandardRoles(),
	})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	_ = p.AssignRole(context.Background(), "boss", authperm.RoleAdmin)
	req := httptest.NewRequest("POST", "/api/perm/roles", strings.NewReader(
		`{"name":"editor","inherits":["user"],"permissions":[{"object":"posts","action":"edit"}]}`))
	req.Header.Set("X-User", "boss")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != 201 {
		t.Fatalf("create role = %d %s", w.Code, w.Body)
	}
	req = httptest.NewRequest("POST", "/api/perm/roles", strings.NewReader(`{"name":"shop/editor"}`))
	req.Header.Set("X-User", "boss")
	req.Header.Set("Content-Type", "application/json")
	slash := httptest.NewRecorder()
	r.ServeHTTP(slash, req)
	if slash.Code != 400 {
		t.Fatalf("role with / = %d, want 400", slash.Code)
	}
	_ = p.AssignRole(context.Background(), "ann", "editor")
	if !p.Can("ann", "posts", "edit") || !p.Can("ann", "anything", "create") {
		t.Fatal("editor did not get own + inherited permissions")
	}
}
