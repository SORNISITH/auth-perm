package authperm

import (
	"net/http"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

const (
	userContextKey  = "perm.current_user"
	rolesContextKey = "perm.current_roles"
)

// CurrentUser returns the authenticated user resolved by auth-perm middleware.
func CurrentUser(c *gin.Context) (User, bool) {
	value, ok := c.Get(userContextKey)
	if !ok {
		return User{}, false
	}
	user, ok := value.(User)
	return user, ok
}

// Require returns Gin middleware that allows only authenticated users who
// satisfy Casbin permission (obj, act).
func (m *Module) Require(obj, act string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		if !ok {
			m.rejectUnauthorized(c)
			return
		}
		allowed, err := m.Enforce(user.ID, obj, act)
		if err != nil || !allowed {
			m.rejectForbidden(c, obj, act)
			return
		}
		c.Next()
	}
}

// RequireAccess maps the HTTP method on obj to a standard access action
// ("read" for GET/HEAD/OPTIONS, "write" for POST/PUT/PATCH, "delete" for DELETE).
func (m *Module) RequireAccess(obj string) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		if !ok {
			m.rejectUnauthorized(c)
			return
		}
		act := ActionForMethod(c.Request.Method)
		allowed, err := m.Enforce(user.ID, obj, act)
		if err != nil || !allowed {
			m.rejectForbidden(c, obj, act)
			return
		}
		c.Next()
	}
}

// RequireRoute protects the route using its matched Gin path (or URL path) and HTTP method action.
func (m *Module) RequireRoute() gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		if !ok {
			m.rejectUnauthorized(c)
			return
		}
		obj := c.FullPath()
		if obj == "" {
			obj = c.Request.URL.Path
		}
		act := ActionForMethod(c.Request.Method)
		allowed, err := m.Enforce(user.ID, obj, act)
		if err != nil || !allowed {
			m.rejectForbidden(c, obj, act)
			return
		}
		c.Next()
	}
}

// RequireAny allows access if the authenticated user satisfies at least one permission.
func (m *Module) RequireAny(perms ...Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		if !ok {
			m.rejectUnauthorized(c)
			return
		}
		for _, p := range perms {
			if m.Can(user.ID, p.Object, p.Action) {
				c.Next()
				return
			}
		}
		m.rejectForbidden(c, "", "")
	}
}

// RequireAll requires the authenticated user to satisfy all listed permissions.
func (m *Module) RequireAll(perms ...Permission) gin.HandlerFunc {
	return func(c *gin.Context) {
		user, ok := m.resolveUser(c)
		if !ok {
			m.rejectUnauthorized(c)
			return
		}
		for _, p := range perms {
			if !m.Can(user.ID, p.Object, p.Action) {
				m.rejectForbidden(c, p.Object, p.Action)
				return
			}
		}
		c.Next()
	}
}

// RequireRole allows access if the authenticated user holds any of the listed roles.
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
				c.Set(rolesContextKey, userRoles)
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

// ActionForMethod maps an HTTP method to a canonical CRUD permission action.
func ActionForMethod(method string) string {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return "read"
	case http.MethodDelete:
		return "delete"
	default:
		return "write"
	}
}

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

// KeepAdmins:
//
//	router.Use(perms.KeepAdmins()) // before routes; Config.Admins always hold Config.AdminRole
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

func containsFold(list []string, value string) bool {
	for _, item := range list {
		if strings.EqualFold(strings.TrimSpace(item), value) {
			return true
		}
	}
	return false
}
