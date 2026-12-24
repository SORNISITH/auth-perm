package authperm

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// IsRoot [Public]: reports whether a user has the root role.
func (m *Module) IsRoot(userID string) bool {
	if m.enforcer == nil || strings.TrimSpace(userID) == "" {
		return false
	}
	roles, err := m.enforcer.GetImplicitRolesForUser(strings.TrimSpace(userID))
	if err != nil {
		return false
	}
	for _, r := range roles {
		if r == m.config.RootRole {
			return true
		}
	}
	return false
}

// protectedRole [Private]: reports whether the role is root or admin.
func (m *Module) protectedRole(name string) bool {
	name = normalizeName(name)
	return name == m.config.RootRole || name == RoleAdmin
}

// builtinRole [Private]: reports whether the role is built in.
func (m *Module) builtinRole(name string) bool {
	name = normalizeName(name)
	if m.protectedRole(name) {
		return true
	}
	for _, r := range []string{RoleUser, RoleGuest, m.config.OwnerRole, m.config.DefaultRole, m.config.GuestRole} {
		if r != "" && name == r {
			return true
		}
	}
	return false
}

// actorID [Private]: returns the ID of the signed-in user.
func (m *Module) actorID(c *gin.Context) string {
	user, _ := CurrentUser(c)
	return user.ID
}

// grantable [Private]: reports whether the actor may give this permission.
func (m *Module) grantable(actor, obj, act string) bool {
	for _, a := range expandAction(act) {
		if a == ActAll || a == ActManage || !m.allowed(actor, true, obj, a) {
			return false
		}
	}
	return true
}

// rootOnly [Private]: replies 403 with a root-only error.
func rootOnly(c *gin.Context, reason string) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"allowed": false, "error": "root only: " + reason})
}

// builtinRoles [Private]: returns the built-in role names.
func (m *Module) builtinRoles() []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range []string{m.config.RootRole, RoleAdmin, RoleUser, RoleGuest, m.config.OwnerRole, m.config.DefaultRole, m.config.GuestRole} {
		if r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}
