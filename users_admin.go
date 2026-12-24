package authperm

import (
	"context"
	"errors"
	"net/http"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/gin-gonic/gin"
)

type userRequest struct {
	Email    string   `json:"email"`
	Username string   `json:"username"`
	Password string   `json:"password"`
	Roles    []string `json:"roles"`
}

func (m *Module) handleCreateUser(c *gin.Context) {
	var req userRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	for _, role := range req.Roles {
		if !m.userRoleAllowed(c, "", role) || !m.roleExists(c, role) {
			return
		}
	}
	if !m.adminEmailAllowed(c, "", req.Email) {
		return
	}
	ctx := c.Request.Context()
	user, err := m.config.UserAdmin.AdminCreateUser(ctx, req.Email, req.Username, req.Password)
	if err != nil {
		userError(c, err)
		return
	}
	for _, role := range req.Roles {
		if _, err := m.enforcer.AddRoleForUser(user.ID, normalizeName(role)); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	roles, _ := m.UserRoles(ctx, user.ID)
	c.JSON(http.StatusCreated, UserSummary{User: User{ID: user.ID, Email: user.Email, Username: user.Username}, Roles: roles})
}

func (m *Module) handleUpdateUser(c *gin.Context) {
	id := c.Param("id")
	var req userRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if !m.userEditAllowed(c, id, false) {
		return
	}
	if !m.adminEmailAllowed(c, id, req.Email) {
		return
	}
	user, err := m.config.UserAdmin.AdminUpdateUser(c.Request.Context(), id, req.Email, req.Username)
	if err != nil {
		userError(c, err)
		return
	}
	roles, _ := m.UserRoles(c.Request.Context(), id)
	c.JSON(http.StatusOK, UserSummary{User: User{ID: user.ID, Email: user.Email, Username: user.Username}, Roles: roles})
}

func (m *Module) handleSetPassword(c *gin.Context) {
	id := c.Param("id")
	var req userRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if !m.userEditAllowed(c, id, false) {
		return
	}
	if err := m.config.UserAdmin.AdminSetPassword(c.Request.Context(), id, req.Password); err != nil {
		userError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"user_id": id, "password": "updated", "sessions": "revoked"})
}

func (m *Module) handleDeleteUser(c *gin.Context) {
	id := c.Param("id")
	if !m.userEditAllowed(c, id, true) {
		return
	}
	if err := m.config.UserAdmin.AdminDeleteUser(c.Request.Context(), id); err != nil {
		userError(c, err)
		return
	}
	if _, err := m.enforcer.DeleteUser(id); err != nil {
		userError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": id})
}

func (m *Module) userEditAllowed(c *gin.Context, target string, deleting bool) bool {
	actor := m.actorID(c)
	switch {
	case deleting && strings.TrimSpace(target) == actor:
		c.AbortWithStatusJSON(http.StatusBadRequest, gin.H{"error": "cannot delete yourself"})
	case deleting && m.lastRoot(target):
		rootOnly(c, "keep at least one root")
	case target == actor || m.IsRoot(actor):
		return true
	case m.outranks(actor, target):
		rootOnly(c, "user with higher access")
	default:
		return true
	}
	return false
}

// adminEmailAllowed: Config.Admins emails receive AdminRole, so only root may hand them out.
func (m *Module) adminEmailAllowed(c *gin.Context, target, email string) bool {
	if !containsFold(m.config.Admins, strings.TrimSpace(email)) || m.IsRoot(m.actorID(c)) {
		return true
	}
	if owner, err := m.users.FindUserByEmail(c.Request.Context(), email); err == nil && owner.ID == target {
		return true
	}
	rootOnly(c, "admin email")
	return false
}

// outranks: name (user ID or role) has a role or permission that actor may not hand out.
func (m *Module) outranks(actor, name string) bool {
	if m.hasProtectedRole(name) {
		return true
	}
	perms, err := m.UserPermissions(context.Background(), name)
	if err != nil {
		return true
	}
	for _, p := range perms {
		if !m.grantable(actor, p.Object, p.Action) {
			return true
		}
	}
	return false
}

func (m *Module) roleExists(c *gin.Context, name string) bool {
	roles, err := m.ListRoles(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return false
	}
	for _, role := range roles {
		if role.Name == normalizeName(name) {
			return true
		}
	}
	c.JSON(http.StatusBadRequest, gin.H{"error": "role not found: " + name})
	return false
}

// hasProtectedRole: name is a user ID or a role; true when it is, holds, or inherits root/admin.
func (m *Module) hasProtectedRole(name string) bool {
	if m.protectedRole(name) {
		return true
	}
	roles, err := m.enforcer.GetImplicitRolesForUser(strings.TrimSpace(name))
	if err != nil {
		return false
	}
	for _, r := range roles {
		if m.protectedRole(r) {
			return true
		}
	}
	return false
}

func (m *Module) lastRoot(userID string) bool {
	if !m.IsRoot(userID) {
		return false
	}
	users, err := m.enforcer.GetUsersForRole(m.config.RootRole)
	if err != nil {
		return false
	}
	roots := 0
	for _, u := range users {
		if !m.builtinRole(u) {
			roots++
		}
	}
	return roots <= 1
}

func userError(c *gin.Context, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, authapi.ErrInvalidUser):
		status = http.StatusBadRequest
	case errors.Is(err, authapi.ErrEmailExists):
		status, err = http.StatusConflict, authapi.ErrEmailExists
	case errors.Is(err, authapi.ErrUserNotFound):
		status = http.StatusNotFound
	case errors.Is(err, authapi.ErrNotSupported):
		status = http.StatusNotImplemented
	}
	c.JSON(status, gin.H{"error": err.Error()})
}
