package authperm

import (
	"embed"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

//go:embed web
var webFS embed.FS

// UIHandler [Public]: serves the role manager page.
func (m *Module) UIHandler() gin.HandlerFunc {
	return func(c *gin.Context) {
		page, err := webFS.ReadFile("web/page.html")
		if err != nil {
			c.Status(http.StatusInternalServerError)
			return
		}
		html := strings.NewReplacer("{{PREFIX}}", m.config.Prefix, "{{LOGIN}}", m.config.LoginURL, "{{REFRESH}}", m.config.RefreshURL).Replace(string(page))
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(html))
	}
}

// serveUIFile [Route]: GET /api/perm/ui/:file
func (m *Module) serveUIFile(c *gin.Context) {
	switch name := c.Param("file"); name {
	case "perm-manager.js", "perm-manager.css", "page.css":
		c.Header("Cache-Control", "no-cache")
		c.FileFromFS("web/"+name, http.FS(webFS))
	default:
		c.Status(http.StatusNotFound)
	}
}
