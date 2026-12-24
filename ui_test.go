package authperm

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	authpermui "github.com/SORNISITH/auth-perm-ui"
	"github.com/gin-gonic/gin"
)

type fakeUI struct{ err error }

func (f fakeUI) Mount(router gin.IRouter, c FrontendConfig) error {
	router.GET("/mine", func(g *gin.Context) { g.String(http.StatusOK, "my page "+c.API) })
	return f.err
}

func TestUI(t *testing.T) {
	for name, c := range map[string]struct {
		config Config
		pages  map[string]string
	}{
		"default":  {Config{}, map[string]string{"/api/perm/ui": `src="/api/perm/ui/perm-manager.js"`, "/api/perm/ui/perm-manager.js": "customElements", "/old": `api="/api/perm"`}},
		"moved":    {Config{UI: authpermui.New(authpermui.Config{Prefix: "/admin/roles"})}, map[string]string{"/admin/roles": `api="/api/perm"`, "/api/perm/ui": "", "/old": `src="/admin/roles/`}},
		"own page": {Config{UI: fakeUI{}}, map[string]string{"/mine": "my page /api/perm", "/api/perm/ui": ""}},
		"off":      {Config{DisableUI: true}, map[string]string{"/api/perm/ui": ""}},
	} {
		router := gin.New()
		c.config.Router, c.config.Auth, c.config.DSN = router, headerAuth{}, t.TempDir()+"/perm.db"
		perms := New(c.config)
		if err := perms.Init(); err != nil {
			t.Fatal(name, err)
		}
		router.GET("/old", perms.UIHandler())
		for path, want := range c.pages {
			w := httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
			if (w.Code == http.StatusOK) != (want != "") || !strings.Contains(w.Body.String(), want) {
				t.Errorf("%s %s = %d", name, path, w.Code)
			}
		}
	}
	router := gin.New()
	if err := New(Config{Router: router.Group("/v1"), Auth: headerAuth{}, DSN: t.TempDir() + "/perm.db"}).Init(); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{"/v1/api/perm/ui": `api="/v1/api/perm"`, "/v1/api/perm/ui/perm-manager.js": "customElements"} {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if body := w.Body.String(); !strings.Contains(body, want) || strings.HasSuffix(path, "/ui") && !strings.Contains(body, `src="/v1/api/perm/ui/perm-manager.js"`) {
			t.Errorf("group %s = %d", path, w.Code)
		}
	}
	bad := errors.New("bad page")
	if err := New(Config{Router: gin.New(), Auth: headerAuth{}, DSN: t.TempDir() + "/perm.db", UI: fakeUI{bad}}).Init(); !errors.Is(err, bad) {
		t.Errorf("error of the page is lost: %v", err)
	}
}
