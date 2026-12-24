package authperm_test

import (
	"context"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-perm"
	"github.com/gin-gonic/gin"
)

type memUsers struct{ users map[string]authapi.User }

func (m *memUsers) AdminListUsers(context.Context) ([]authapi.User, error) { return nil, nil }
func (m *memUsers) AdminCreateUser(_ context.Context, email, username, password string) (authapi.User, error) {
	if len(password) < 8 {
		return authapi.User{}, authapi.ErrInvalidUser
	}
	for _, u := range m.users {
		if u.Email == email {
			return authapi.User{}, authapi.ErrEmailExists
		}
	}
	u := authapi.User{ID: "id-" + username, Email: email, Username: username}
	m.users[u.ID] = u
	return u, nil
}
func (m *memUsers) AdminUpdateUser(_ context.Context, id, email, username string) (authapi.User, error) {
	if _, ok := m.users[id]; !ok {
		return authapi.User{}, authapi.ErrUserNotFound
	}
	m.users[id] = authapi.User{ID: id, Email: email, Username: username}
	return m.users[id], nil
}
func (m *memUsers) AdminSetPassword(_ context.Context, id, _ string) error {
	if _, ok := m.users[id]; !ok {
		return authapi.ErrUserNotFound
	}
	return nil
}
func (m *memUsers) AdminDeleteUser(_ context.Context, id string) error {
	if _, ok := m.users[id]; !ok {
		return authapi.ErrUserNotFound
	}
	delete(m.users, id)
	return nil
}

func TestUserAdminRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	r := gin.New()
	users := &memUsers{users: map[string]authapi.User{}}
	for _, id := range []string{"r1", "a1", "a2", "u1"} {
		users.users[id] = authapi.User{ID: id, Email: id + "@example.com", Username: id}
	}
	p := authperm.New(authperm.Config{
		Router: r, Auth: headerAuth{}, UserAdmin: users, Dialect: authperm.SQLite,
		DSN: filepath.Join(t.TempDir(), "u.db"), Roles: authperm.StandardRoles(),
	})
	if err := p.Init(); err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	ctx := context.Background()
	_ = p.AssignRole(ctx, "r1", authperm.RoleRoot)
	_ = p.AssignRole(ctx, "a1", authperm.RoleAdmin)
	_ = p.AssignRole(ctx, "a2", authperm.RoleAdmin)

	for _, c := range []struct {
		user, method, path, body string
		want                     int
	}{
		{"a1", "POST", "/api/perm/users", `{"email":"new@example.com","username":"new","password":"password1","roles":["user"]}`, 201},
		{"a1", "POST", "/api/perm/users", `{"email":"new@example.com","username":"dup","password":"password1"}`, 409},
		{"a1", "POST", "/api/perm/users", `{"email":"bad@example.com","username":"bad","password":"short"}`, 400},
		{"a1", "POST", "/api/perm/users", `{"email":"boss@example.com","username":"boss","password":"password1","roles":["admin"]}`, 403},
		{"a1", "PATCH", "/api/perm/users/u1", `{"email":"u1b@example.com","username":"u1b"}`, 200},
		{"a1", "PATCH", "/api/perm/users/a1", `{"email":"me@example.com","username":"me"}`, 200},
		{"a1", "PATCH", "/api/perm/users/a2", `{"email":"a2b@example.com","username":"a2b"}`, 403},
		{"a1", "PATCH", "/api/perm/users/r1", `{"email":"r@example.com","username":"r"}`, 403},
		{"a1", "PUT", "/api/perm/users/r1/password", `{"password":"password1"}`, 403},
		{"a1", "PUT", "/api/perm/users/u1/password", `{"password":"password1"}`, 200},
		{"a1", "DELETE", "/api/perm/users/a2", "", 403},
		{"a1", "DELETE", "/api/perm/users/a1", "", 400},
		{"a1", "DELETE", "/api/perm/users/u1", "", 200},
		{"a1", "DELETE", "/api/perm/users/u1", "", 404},
		{"u2", "POST", "/api/perm/users", `{"email":"z@example.com","username":"zzz","password":"password1"}`, 403},
		{"r1", "DELETE", "/api/perm/users/a2", "", 200},
		{"r1", "DELETE", "/api/perm/users/r1", "", 400},
		{"r1", "DELETE", "/api/perm/users/r1/roles/root", "", 403},
		{"r1", "POST", "/api/perm/users", `{"email":"boss@example.com","username":"boss","password":"password1","roles":["admin"]}`, 201},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		req.Header.Set("X-User", c.user)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != c.want {
			t.Errorf("%s %s %s = %d, want %d (%s)", c.user, c.method, c.path, w.Code, c.want, w.Body)
		}
	}
	if roles, _ := p.UserRoles(ctx, "a2"); len(roles) != 0 {
		t.Fatalf("deleted user kept roles: %v", roles)
	}
	if !p.IsRoot("r1") {
		t.Fatal("last root lost")
	}
}
