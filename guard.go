package authperm

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// IsRoot: perms.IsRoot(user.ID)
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

func (m *Module) protectedRole(name string) bool {
	name = normalizeName(name)
	return name == m.config.RootRole || name == RoleAdmin
}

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

func (m *Module) actorID(c *gin.Context) string {
	user, _ := CurrentUser(c)
	return user.ID
}

func (m *Module) grantable(actor, obj, act string) bool {
	for _, a := range expandAction(act) {
		if a == ActAll || a == ActManage || !m.allowed(actor, true, obj, a) {
			return false
		}
	}
	return true
}

func rootOnly(c *gin.Context, reason string) {
	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"allowed": false, "error": "root only: " + reason})
}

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
