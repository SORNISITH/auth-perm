package authperm

import (
	"strings"

	authpermui "github.com/SORNISITH/auth-perm-ui"
	"github.com/gin-gonic/gin"
)

// FrontendConfig [Public]: paths passed to a Frontend.
type FrontendConfig = authpermui.Host

// Frontend [Interface]: mounts the page to manage users and roles.
type Frontend interface {
	Mount(router gin.IRouter, config FrontendConfig) error
}

// frontendConfig [Private]: returns the paths for the page.
func (m *Module) frontendConfig(router gin.IRouter) FrontendConfig {
	return FrontendConfig{Prefix: m.config.Prefix + "/ui", API: basePath(router) + m.config.Prefix, LoginURL: m.config.LoginURL, RefreshURL: m.config.RefreshURL}
}

// frontend [Private]: returns Config.UI or the page from auth-perm-ui.
func (m *Module) frontend() Frontend {
	if m.config.UI != nil {
		return m.config.UI
	}
	return authpermui.New(authpermui.Config{})
}

// Deprecated: use Config.UI: authpermui.New(authpermui.Config{Prefix: "/admin/roles"}).
func (m *Module) UIHandler() gin.HandlerFunc {
	ui, ok := m.frontend().(*authpermui.Module)
	if !ok {
		ui = authpermui.New(authpermui.Config{})
	}
	return ui.Page(m.frontendConfig(m.config.Router))
}

// basePath [Private]: returns the address of a router group, "" for the main router.
func basePath(router gin.IRouter) string {
	if group, ok := router.(interface{ BasePath() string }); ok {
		return strings.TrimRight(group.BasePath(), "/")
	}
	return ""
}
