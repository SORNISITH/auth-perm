package authperm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

type headerAuth struct{}

func (headerAuth) CurrentUser(c *gin.Context) (authapi.User, bool) {
	id := c.GetHeader("X-User")
	return authapi.User{ID: id, Email: id + "@example.com"}, id != ""
}
func (headerAuth) InjectUser() gin.HandlerFunc  { return func(*gin.Context) {} }
func (headerAuth) RequireAuth() gin.HandlerFunc { return func(*gin.Context) {} }

func TestRequireOwnerInWrap(t *testing.T) {
	perms := New(Config{Auth: headerAuth{}, DSN: t.TempDir() + "/perm.db", Roles: StandardRoles(), DefaultRole: RoleUser})
	if err := perms.Init(); err != nil {
		t.Fatal(err)
	}
	if err := perms.Grant(context.Background(), RoleOwner, "posts", ActDelete); err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux := http.NewServeMux()
	mux.Handle("DELETE /posts/{id}", authapi.Wrap(ok, perms.RequireOwner("posts", func(c *gin.Context) (string, error) {
		return map[string]string{"1": "ann"}[c.Request.PathValue("id")], nil
	})))
	for user, want := range map[string]int{"ann": http.StatusNoContent, "bob": http.StatusForbidden, "": http.StatusUnauthorized} {
		r := httptest.NewRequest(http.MethodDelete, "/posts/1", nil)
		r.Header.Set("X-User", user)
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("user %q = %d, want %d", user, w.Code, want)
		}
	}
}
