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
		Roles: authperm.StandardRoles(), Admins: []string{"root@example.com"}, AdminRole: authperm.RoleRoot,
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
		{"a1", "DELETE", "/api/perm/roles/r1", "", 403},
		{"a1", "DELETE", "/api/perm/roles/super", "", 403},
		{"r1", "DELETE", "/api/perm/roles/missing", "", 400},
		{"r1", "DELETE", "/api/perm/users/r1/roles/root", "", 403},
		{"a1", "POST", "/api/perm/users/u1/roles", `{"role":"edittor"}`, 400},
		{"a1", "POST", "/api/perm/users", `{"email":"n@example.com","username":"new","password":"password1","roles":["edittor"]}`, 400},
		{"a1", "PATCH", "/api/perm/users/a1", `{"email":"Root@example.com","username":"me"}`, 403},
		{"a1", "POST", "/api/perm/users", `{"email":"root@example.com","username":"root","password":"password1"}`, 403},
		{"r1", "POST", "/api/perm/users", `{"email":"root@example.com","username":"root","password":"password1"}`, 201},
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

func TestRoleRoutesMatchRealAccess(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ctx := context.Background()
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "c.db")})
	if err := store.Init(ctx); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	r := gin.New()
	p := authperm.New(authperm.Config{Router: r, Auth: headerAuth{}, DB: store.DB, Roles: authperm.StandardRoles(), DefaultRole: authperm.RoleUser})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	do := func(user, method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("X-User", user)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}
	for action, want := range map[string]string{"view": `"allowed":true`, "delete": `"allowed":false`} {
		if w := do("u1", "POST", "/api/perm/check", `{"object":"posts","action":"`+action+`"}`); !strings.Contains(w.Body.String(), want) {
			t.Errorf("check %s = %s", action, w.Body)
		}
	}

	user, err := store.CreateUser(ctx, "solo@example.com", "solo", []byte("hash"))
	if err != nil {
		t.Fatal(err)
	}
	_ = p.AssignRole(ctx, user.ID, authperm.RoleRoot)
	_ = p.Grant(ctx, user.ID, "reports", "view")
	if w := do(user.ID, "DELETE", "/api/perm/roles/"+user.ID, ""); w.Code != 400 || !p.IsRoot(user.ID) {
		t.Errorf("user deleted as a role: %d, still root %v", w.Code, p.IsRoot(user.ID))
	}
}

func TestAdminsCannotSignUp(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "a.db")})
	r := gin.New()
	auth := authapi.New(authapi.Config{Router: r, Database: store, SessionKey: []byte(strings.Repeat("k", 32))})
	if err := auth.Init(); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p := authperm.New(authperm.Config{Auth: auth, DB: store.DB, Dialect: authperm.SQLite, Admins: []string{"Root@example.com"}})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	for email, want := range map[string]int{"root@example.com": 409, "ann@example.com": 303} {
		req := httptest.NewRequest("POST", "/api/register", strings.NewReader("email="+email+"&username=someone&password=password1"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != want {
			t.Errorf("sign-up with %s = %d, want %d", email, w.Code, want)
		}
	}
}

func TestEmailChangeKeepsSession(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "e.db")})
	r := gin.New()
	auth := authapi.New(authapi.Config{Router: r, Database: store, SessionKey: []byte(strings.Repeat("k", 32))})
	if err := auth.Init(); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	r.GET("/api/me", auth.RequireAuth(), func(c *gin.Context) { user, _ := authapi.CurrentUser(c); c.String(200, user.Email) })
	req := httptest.NewRequest("POST", "/api/register", strings.NewReader("email=a@example.com&username=ann&password=password1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	login := httptest.NewRecorder()
	r.ServeHTTP(login, req)
	user, err := store.FindUserByEmail(context.Background(), "a@example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := auth.AdminUpdateUser(context.Background(), user.ID, "b@example.com", "ann"); err != nil {
		t.Fatal(err)
	}
	me := httptest.NewRequest("GET", "/api/me", nil)
	for _, cookie := range login.Result().Cookies() {
		me.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, me)
	if w.Code != 200 || w.Body.String() != "b@example.com" {
		t.Fatalf("after email change: %d %s", w.Code, w.Body)
	}
}

func TestLastRootCannotDeleteAccount(t *testing.T) {
	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: filepath.Join(t.TempDir(), "d.db")})
	auth := authapi.New(authapi.Config{Router: gin.New(), Database: store, SessionKey: []byte(strings.Repeat("k", 32)), EnableAccount: true})
	if err := auth.Init(); err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	p := authperm.New(authperm.Config{Auth: auth, DB: store.DB, Dialect: authperm.SQLite, Roles: authperm.StandardRoles()})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	for _, id := range []string{"ann", "bob"} {
		if err := p.AssignRole(ctx, id, authperm.RoleRoot); err != nil {
			t.Fatal(err)
		}
	}
	if err := auth.OnDelete(ctx, authapi.User{ID: "ann"}); err != nil {
		t.Fatal(err)
	}
	if roles, _ := p.UserRoles(ctx, "ann"); len(roles) != 0 {
		t.Fatal("roles left", roles)
	}
	if auth.OnDelete(ctx, authapi.User{ID: "bob"}) == nil {
		t.Fatal("the last root can delete the account")
	}
}
