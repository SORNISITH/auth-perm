// Demo of auth-perm: go run ./example, then open http://127.0.0.1:8087
package main

import (
	"context"
	"database/sql"
	_ "embed"
	"html/template"
	"log"
	"net/http"

	authapi "github.com/SORNISITH/auth-api"
	authperm "github.com/SORNISITH/auth-perm"
	themeui "github.com/SORNISITH/theme-ui"
	"github.com/gin-gonic/gin"
	_ "modernc.org/sqlite"
)

//go:embed index.html
var pageText string

var page = template.Must(template.New("page").Parse(pageText))

// demoAuth [Private]: everyone is the user "demo", never use it in a real app.
type demoAuth struct{}

func (demoAuth) CurrentUser(*gin.Context) (authapi.User, bool) {
	return authapi.User{ID: "demo", Email: "demo@example.com", Username: "demo"}, true
}
func (demoAuth) InjectUser() gin.HandlerFunc  { return func(*gin.Context) {} }
func (demoAuth) RequireAuth() gin.HandlerFunc { return func(*gin.Context) {} }

// demoUsers [Private]: in-memory directory stand-in for auth-api users.
type demoUsers struct{ list []authperm.User }

func (u demoUsers) FindUserByID(_ context.Context, id string) (authperm.User, error) {
	for _, user := range u.list {
		if user.ID == id {
			return user, nil
		}
	}
	return authperm.User{}, authapi.ErrUserNotFound
}

func (u demoUsers) FindUserByEmail(_ context.Context, email string) (authperm.User, error) {
	for _, user := range u.list {
		if user.Email == email {
			return user, nil
		}
	}
	return authperm.User{}, authapi.ErrUserNotFound
}

func (u demoUsers) ListUsers(context.Context) ([]authperm.User, error) { return u.list, nil }

// check [Private]: stops the demo on a setup error.
func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	db, err := sql.Open("sqlite", ":memory:")
	check(err)
	db.SetMaxOpenConns(1)
	r := gin.New()
	check(themeui.New(themeui.Config{Router: r, Pick: func(c *gin.Context) themeui.Theme {
		name, _ := c.Cookie("theme")
		theme, _ := themeui.Find(name)
		return theme
	}}).Init())
	r.GET("/", func(c *gin.Context) {
		if name, set := c.GetQuery("theme"); set {
			if theme, ok := themeui.Find(name); ok {
				c.SetCookie("theme", theme.Name, 0, "/", "", false, true)
			} else {
				c.SetCookie("theme", "", -1, "/", "", false, true)
			}
			c.Redirect(http.StatusSeeOther, "/")
			return
		}
		name, _ := c.Cookie("theme")
		theme, _ := themeui.Find(name)
		c.Header("Content-Type", "text/html; charset=utf-8")
		if err := page.Execute(c.Writer, gin.H{"Themes": themeui.Themes, "Theme": theme}); err != nil {
			log.Print(err)
		}
	})

	users := demoUsers{list: []authperm.User{
		{ID: "demo", Email: "demo@example.com", Username: "demo"},
		{ID: "staff1", Email: "staff@example.com", Username: "staff"},
	}}
	perms := authperm.New(authperm.Config{
		Router:    r,
		Auth:      demoAuth{},
		DB:        db,
		Dialect:   authperm.SQLite,
		Users:     users,
		Roles:     authperm.StandardRoles(),
		Admins:    []string{"demo@example.com"},
		DisableUI: true,
	})
	check(perms.Init())
	r.GET("/demo/protected", perms.Require("perm", "manage"), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"allowed": true, "user": "demo"})
	})
	check(r.Run("127.0.0.1:8087"))
}
