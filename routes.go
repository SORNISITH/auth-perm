package authperm

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// createRoleRequest [Private]: body of POST /roles.
type createRoleRequest struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions"`
	Inherits    []string     `json:"inherits"`
}

// policyRequest [Private]: body of POST and DELETE /policies.
type policyRequest struct {
	Subject string `json:"subject"`
	Object  string `json:"object"`
	Action  string `json:"action"`
}

// assignRoleRequest [Private]: body of POST /users/:id/roles.
type assignRoleRequest struct {
	Role string `json:"role"`
}

// checkRequest [Private]: body of POST /check.
type checkRequest struct {
	Subject string `json:"subject"`
	Object  string `json:"object"`
	Action  string `json:"action"`
}

// RegisterRoutes [Public]: mounts the API and UI, panics when the UI has a wrong Config.
func (m *Module) RegisterRoutes(router gin.IRouter) {
	if err := m.mount(router); err != nil {
		panic(err)
	}
}

// mount [Private]: mounts the UI and the API under Config.Prefix.
func (m *Module) mount(router gin.IRouter) error {
	if router == nil {
		return nil
	}
	if !m.config.DisableUI {
		if err := m.frontend().Mount(router, m.frontendConfig(router)); err != nil {
			return err
		}
	}
	group := router.Group(m.config.Prefix)
	group.GET("/me", m.handleMe)
	group.POST("/check", m.handleCheck)

	group.GET("/roles", m.Require("perm", ActManage), m.handleListRoles)
	group.POST("/roles", m.Require("perm", ActManage), m.handleCreateRole)
	group.DELETE("/roles/:role", m.Require("perm", ActManage), m.handleDeleteRole)

	group.POST("/policies", m.Require("perm", ActManage), m.handleGrantPolicy)
	group.DELETE("/policies", m.Require("perm", ActManage), m.handleRevokePolicy)

	group.GET("/users", m.Require("perm", ActManage), m.handleListUsers)
	group.GET("/users/:id/roles", m.Require("perm", ActManage), m.handleGetUserRoles)
	group.POST("/users/:id/roles", m.Require("perm", ActManage), m.handleAssignUserRole)
	group.DELETE("/users/:id/roles/:role", m.Require("perm", ActManage), m.handleUnassignUserRole)
	if m.config.UserAdmin != nil {
		group.POST("/users", m.Require("perm", ActManage), m.handleCreateUser)
		group.PATCH("/users/:id", m.Require("perm", ActManage), m.handleUpdateUser)
		group.PUT("/users/:id/password", m.Require("perm", ActManage), m.handleSetPassword)
		group.DELETE("/users/:id", m.Require("perm", ActManage), m.handleDeleteUser)
	}
	return nil
}

// handleMe [Route]: GET /api/perm/me
func (m *Module) handleMe(c *gin.Context) {
	user, ok := m.resolveUser(c)
	if !ok {
		m.rejectUnauthorized(c)
		return
	}
	roles, err := m.UserRoles(c.Request.Context(), user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	perms, err := m.UserPermissions(c.Request.Context(), user.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"user": User{
			ID:       user.ID,
			Email:    user.Email,
			Username: user.Username,
		},
		"roles":       roles,
		"permissions": perms,
		"root":        m.IsRoot(user.ID),
		"manage":      m.allowed(user.ID, true, "perm", ActManage),
		"builtin":     m.builtinRoles(),
		"protected":   []string{m.config.RootRole, RoleAdmin},
		"dynamic":     []string{m.config.OwnerRole, m.config.GuestRole},
		"default":     m.config.DefaultRole,
		"users_admin": m.config.UserAdmin != nil,
	})
}

// handleCheck [Route]: POST /api/perm/check
func (m *Module) handleCheck(c *gin.Context) {
	user, ok := m.resolveUser(c)
	if !ok {
		m.rejectUnauthorized(c)
		return
	}
	var req checkRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if req.Object == "" || req.Action == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "object and action are required"})
		return
	}
	subject := user.ID
	if req.Subject != "" && req.Subject != user.ID {
		if !m.Can(user.ID, "perm", ActManage) {
			m.rejectForbidden(c, "perm", ActManage)
			return
		}
		subject = req.Subject
	}
	c.JSON(http.StatusOK, gin.H{
		"subject": subject,
		"object":  req.Object,
		"action":  req.Action,
		"allowed": m.allowed(subject, true, req.Object, req.Action),
	})
}

// handleListRoles [Route]: GET /api/perm/roles
func (m *Module) handleListRoles(c *gin.Context) {
	roles, err := m.ListRoles(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

// handleCreateRole [Route]: POST /api/perm/roles
func (m *Module) handleCreateRole(c *gin.Context) {
	var req createRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	// The name is a part of the URL in other routes.
	if strings.Contains(req.Name, "/") {
		c.JSON(http.StatusBadRequest, gin.H{"error": "role name cannot contain /"})
		return
	}
	if actor := m.actorID(c); !m.IsRoot(actor) {
		if m.builtinRole(req.Name) {
			rootOnly(c, "built-in role")
			return
		}
		for _, parent := range req.Inherits {
			if m.outranks(actor, parent) {
				rootOnly(c, "inherit "+parent)
				return
			}
		}
		for _, p := range req.Permissions {
			if !m.grantable(actor, p.Object, p.Action) {
				rootOnly(c, "grant "+p.Object+":"+p.Action)
				return
			}
		}
	}
	if err := m.Seed(c.Request.Context(), Role{Name: req.Name, Description: req.Description, Permissions: req.Permissions, Inherits: req.Inherits}); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrRoleRequired) || errors.Is(err, ErrInvalidInput) {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	perms, _ := m.RolePermissions(c.Request.Context(), req.Name)
	c.JSON(http.StatusCreated, Role{
		Name:        normalizeName(req.Name),
		Description: req.Description,
		Permissions: perms,
		Inherits:    req.Inherits,
	})
}

// handleDeleteRole [Route]: DELETE /api/perm/roles/:role
func (m *Module) handleDeleteRole(c *gin.Context) {
	role := c.Param("role")
	if normalizeName(role) == m.config.RootRole {
		rootOnly(c, "root role is permanent")
		return
	}
	if actor := m.actorID(c); !m.IsRoot(actor) && (m.builtinRole(role) || m.outranks(actor, role)) {
		rootOnly(c, "built-in or higher role")
		return
	}
	// Refuses a user ID.
	if _, err := m.users.FindUserByID(c.Request.Context(), role); err == nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "role not found: " + role})
		return
	}
	if !m.roleExists(c, role) {
		return
	}
	if err := m.DeleteRole(c.Request.Context(), role); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": normalizeName(role)})
}

// handleGrantPolicy [Route]: POST /api/perm/policies
func (m *Module) handleGrantPolicy(c *gin.Context) {
	var req policyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if !m.policyAllowed(c, req) {
		return
	}
	if err := m.Grant(c.Request.Context(), req.Subject, req.Object, req.Action); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrInvalidInput) {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusCreated, req)
}

// handleRevokePolicy [Route]: DELETE /api/perm/policies
func (m *Module) handleRevokePolicy(c *gin.Context) {
	var req policyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if !m.policyAllowed(c, req) {
		return
	}
	if err := m.Revoke(c.Request.Context(), req.Subject, req.Object, req.Action); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrInvalidInput) {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"revoked": req})
}

// handleListUsers [Route]: GET /api/perm/users
func (m *Module) handleListUsers(c *gin.Context) {
	users, err := m.UsersWithRoles(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

// handleGetUserRoles [Route]: GET /api/perm/users/:id/roles
func (m *Module) handleGetUserRoles(c *gin.Context) {
	userID := c.Param("id")
	if m.users != nil {
		if _, err := m.users.FindUserByID(c.Request.Context(), userID); errors.Is(err, ErrUserNotFound) {
			c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
			return
		} else if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
	}
	roles, err := m.UserRoles(c.Request.Context(), userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	perms, err := m.UserPermissions(c.Request.Context(), userID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"user_id":     userID,
		"roles":       roles,
		"permissions": perms,
	})
}

// handleAssignUserRole [Route]: POST /api/perm/users/:id/roles
func (m *Module) handleAssignUserRole(c *gin.Context) {
	userID := c.Param("id")
	var req assignRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if !m.userRoleAllowed(c, userID, req.Role) || !m.roleExists(c, req.Role) {
		return
	}
	if err := m.AssignRole(c.Request.Context(), userID, req.Role); err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrUserNotFound):
			status = http.StatusNotFound
		case errors.Is(err, ErrInvalidInput), errors.Is(err, ErrRoleRequired):
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	roles, _ := m.UserRoles(c.Request.Context(), userID)
	c.JSON(http.StatusOK, gin.H{"user_id": userID, "roles": roles})
}

// handleUnassignUserRole [Route]: DELETE /api/perm/users/:id/roles/:role
func (m *Module) handleUnassignUserRole(c *gin.Context) {
	userID := c.Param("id")
	role := c.Param("role")
	if !m.userRoleAllowed(c, userID, role) {
		return
	}
	if err := m.UnassignRole(c.Request.Context(), userID, role); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	roles, _ := m.UserRoles(c.Request.Context(), userID)
	c.JSON(http.StatusOK, gin.H{"user_id": userID, "roles": roles})
}

// policyAllowed [Private]: checks whether the signed-in user may change this permission.
func (m *Module) policyAllowed(c *gin.Context, req policyRequest) bool {
	actor := m.actorID(c)
	if normalizeName(req.Subject) == m.config.RootRole && c.Request.Method == http.MethodDelete {
		rootOnly(c, "root role is permanent")
		return false
	}
	if m.IsRoot(actor) {
		return true
	}
	switch {
	case m.builtinRole(req.Subject):
		rootOnly(c, "built-in role "+req.Subject)
	case m.IsRoot(req.Subject):
		rootOnly(c, "root user")
	case !m.grantable(actor, req.Object, req.Action):
		rootOnly(c, "grant "+req.Object+":"+req.Action)
	default:
		return true
	}
	return false
}

// userRoleAllowed [Private]: checks whether the signed-in user may give or remove this role.
func (m *Module) userRoleAllowed(c *gin.Context, userID, role string) bool {
	actor := m.actorID(c)
	if c.Request.Method == http.MethodDelete && normalizeName(role) == m.config.RootRole && m.lastRoot(userID) {
		rootOnly(c, "keep at least one root")
		return false
	}
	if m.IsRoot(actor) {
		return true
	}
	switch {
	case m.outranks(actor, role):
		rootOnly(c, "role "+role)
	case m.IsRoot(userID):
		rootOnly(c, "root user")
	default:
		return true
	}
	return false
}
