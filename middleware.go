package authperm

import (
	"net/http"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

const userContextKey = "perm.current_user"

// Authorizer [Interface]: protects routes by permission.
type Authorizer interface {
	Require(obj, act string) gin.HandlerFunc
}

var _ Authorizer = (*Module)(nil)

// CurrentUser [Public]: returns the user stored in the Gin context.
func CurrentUser(c *gin.Context) (User, bool) {
	value, ok := c.Get(userContextKey)
	if !ok {
		return User{}, false
	}
	user, ok := value.(User)
	return user, ok
}

// Require [Public]: allows users with this permission.
func (m *Module) Require(obj, act string) gin.HandlerFunc {
	return func(c *gin.Context) { m.check(c, obj, act, nil) }
}

// RequireAccess [Public]: allows users with the permission that matches the HTTP method.
func (m *Module) RequireAccess(obj string) gin.HandlerFunc {
	return func(c *gin.Context) { m.check(c, obj, actionForMethod(c.Request.Method), nil) }
}

// RequireOwner [Public]: allows users with the permission or the owner of the item.
func (m *Module) RequireOwner(obj string, ownerOf func(*gin.Context) (string, error)) gin.HandlerFunc {
	return func(c *gin.Context) { m.check(c, obj, actionForMethod(c.Request.Method), ownerOf) }
}

// RequireRoute [Public]: allows users with permission on the route path.
func (m *Module) RequireRoute() gin.HandlerFunc {
	return func(c *gin.Context) {
		obj := c.FullPath()
		if obj == "" {
			obj = c.Request.URL.Path
		}
		m.check(c, obj, actionForMethod(c.Request.Method), nil)
	}
}

// RequireAny [Public]: allows users with at least one of the permissions.
func (m *Module) RequireAny(perms ...Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		for _, p := range perms {
			if m.allowed(user.ID, ok, p.Object, p.Action) {
				c.Next()
				return
			}
		}
		if !ok {
			m.rejectUnauthorized(c)
			return
		}
		m.rejectForbidden(c, "", "")
	}
}

// RequireAll [Public]: allows users with all of the permissions.
func (m *Module) RequireAll(perms ...Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		for _, p := range perms {
			if !m.allowed(user.ID, ok, p.Object, p.Action) {
				if !ok {
					m.rejectUnauthorized(c)
					return
				}
				m.rejectForbidden(c, p.Object, p.Action)
				return
			}
		}
		c.Next()
	}
}

// check [Private]: runs the permission check for a request.
func (m *Module) check(c *gin.Context, obj, act string, ownerOf func(*gin.Context) (string, error)) {
	user, ok := m.resolveUser(c)
	if m.allowed(user.ID, ok, obj, act) {
		c.Next()
		return
	}
	if !ok {
		m.rejectUnauthorized(c)
		return
	}
	if ownerOf != nil {
		if owner, err := ownerOf(c); err == nil && owner != "" && owner == user.ID && m.Can(m.config.OwnerRole, obj, act) {
			c.Next()
			return
		}
	}
	m.rejectForbidden(c, obj, act)
}

// allowed [Private]: checks a permission with the default and guest roles.
func (m *Module) allowed(userID string, loggedIn bool, obj, act string) bool {
	if !loggedIn {
		return m.config.GuestRole != "" && m.Can(m.config.GuestRole, obj, act)
	}
	return m.Can(userID, obj, act) || (m.config.DefaultRole != "" && m.Can(m.config.DefaultRole, obj, act))
}

// RequireRole [Public]: allows users with one of the roles.
func (m *Module) RequireRole(roles ...string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		if !ok {
			m.rejectUnauthorized(c)
			return
		}
		if m.enforcer != nil {
			userRoles, err := m.enforcer.GetImplicitRolesForUser(user.ID)
			if err == nil {
				for _, required := range roles {
					for _, held := range userRoles {
						if held == normalizeName(required) {
							c.Next()
							return
						}
					}
				}
			}
		}
		m.rejectForbidden(c, "role", strings.Join(roles, ","))
	}
}

// actionForMethod [Private]: returns the action for an HTTP method.
func actionForMethod(method string) string {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return ActView
	case http.MethodPost:
		return ActCreate
	case http.MethodDelete:
		return ActDelete
	default:
		return ActEdit
	}
}

// resolveUser [Private]: finds the signed-in user and stores it in the context.
func (m *Module) resolveUser(c *gin.Context) (authapi.User, bool) {
	if m.config.Auth != nil {
		if user, ok := m.config.Auth.CurrentUser(c); ok && user.ID != "" {
			c.Set(userContextKey, User{ID: user.ID, Email: user.Email, Username: user.Username})
			return user, true
		}
	}
	if user, ok := authapi.CurrentUser(c); ok && user.ID != "" {
		c.Set(userContextKey, User{ID: user.ID, Email: user.Email, Username: user.Username})
		return user, true
	}
	return authapi.User{}, false
}

// rejectUnauthorized [Private]: replies 401 or runs OnUnauthorized.
func (m *Module) rejectUnauthorized(c *gin.Context) {
	if m.config.OnUnauthorized != nil {
		m.config.OnUnauthorized(c)
		c.Abort()
		return
	}
	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"authenticated": false,
		"error":         "authentication required",
	})
}

// rejectForbidden [Private]: replies 403 or runs OnForbidden.
func (m *Module) rejectForbidden(c *gin.Context, obj, act string) {
	if m.config.OnForbidden != nil {
		m.config.OnForbidden(c)
		c.Abort()
		return
	}
	payload := gin.H{
		"allowed": false,
		"error":   "forbidden: insufficient permission",
	}
	if obj != "" {
		payload["object"] = obj
	}
	if act != "" {
		payload["action"] = act
	}
	c.AbortWithStatusJSON(http.StatusForbidden, payload)
}

// KeepAdmins [Public]: gives AdminRole to users in Config.Admins.
func (m *Module) KeepAdmins() gin.HandlerFunc {
	return func(c *gin.Context) {
		if m.config.Auth == nil || len(m.config.Admins) == 0 || m.enforcer == nil {
			c.Next()
			return
		}
		user, ok := m.config.Auth.CurrentUser(c)
		email := strings.TrimSpace(user.Email)
		if !ok || user.ID == "" || !containsFold(m.config.Admins, email) {
			c.Next()
			return
		}
		has, err := m.enforcer.HasRoleForUser(user.ID, m.config.AdminRole)
		if err == nil && !has {
			err = m.AssignRole(c.Request.Context(), user.ID, m.config.AdminRole)
		}
		if err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"error": "could not load admin permissions"})
			return
		}
		c.Next()
	}
}

// containsFold [Private]: reports whether the list has the value, ignoring case.
func containsFold(list []string, value string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), value) {
			return true
		}
	}
	return false
}
