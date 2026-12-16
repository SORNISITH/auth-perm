package authperm

import (
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"
)

type createRoleRequest struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Permissions []Permission `json:"permissions"`
}

type policyRequest struct {
	Subject string `json:"subject"`
	Object  string `json:"object"`
	Action  string `json:"action"`
}

type assignRoleRequest struct {
	Role string `json:"role"`
}

type checkRequest struct {
	Subject string `json:"subject"`
	Object  string `json:"object"`
	Action  string `json:"action"`
}

// RegisterRoutes mounts the permission management and inspection API under Config.Prefix.
func (m *Module) RegisterRoutes(router gin.IRouter) {
	if router == nil {
		return
	}
	group := router.Group(m.config.Prefix)

	group.GET("/me", m.handleMe)
	group.POST("/check", m.handleCheck)

	group.GET("/roles", m.Require("perm", "read"), m.handleListRoles)
	group.POST("/roles", m.Require("perm", "write"), m.handleCreateRole)
	group.DELETE("/roles/:role", m.Require("perm", "write"), m.handleDeleteRole)

	group.POST("/policies", m.Require("perm", "write"), m.handleGrantPolicy)
	group.DELETE("/policies", m.Require("perm", "write"), m.handleRevokePolicy)

	group.GET("/users", m.Require("perm", "read"), m.handleListUsers)
	group.GET("/users/:id/roles", m.Require("perm", "read"), m.handleGetUserRoles)
	group.POST("/users/:id/roles", m.Require("perm", "write"), m.handleAssignUserRole)
	group.DELETE("/users/:id/roles/:role", m.Require("perm", "write"), m.handleUnassignUserRole)
}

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
	})
}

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
		if !m.Can(user.ID, "perm", "read") {
			m.rejectForbidden(c, "perm", "read")
			return
		}
		subject = req.Subject
	}
	allowed, err := m.Enforce(subject, req.Object, req.Action)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"subject": subject,
		"object":  req.Object,
		"action":  req.Action,
		"allowed": allowed,
	})
}

func (m *Module) handleListRoles(c *gin.Context) {
	roles, err := m.ListRoles(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"roles": roles})
}

func (m *Module) handleCreateRole(c *gin.Context) {
	var req createRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
		return
	}
	if err := m.AddRole(c.Request.Context(), req.Name, req.Description); err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, ErrRoleRequired) || errors.Is(err, ErrInvalidInput) {
			status = http.StatusBadRequest
		}
		c.JSON(status, gin.H{"error": err.Error()})
		return
	}
	for _, p := range req.Permissions {
		if err := m.Grant(c.Request.Context(), req.Name, p.Object, p.Action); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
	}
	perms, _ := m.RolePermissions(c.Request.Context(), req.Name)
	c.JSON(http.StatusCreated, Role{
		Name:        normalizeName(req.Name),
		Description: req.Description,
		Permissions: perms,
	})
}

func (m *Module) handleDeleteRole(c *gin.Context) {
	role := c.Param("role")
	if err := m.DeleteRole(c.Request.Context(), role); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"deleted": normalizeName(role)})
}

func (m *Module) handleGrantPolicy(c *gin.Context) {
	var req policyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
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

func (m *Module) handleRevokePolicy(c *gin.Context) {
	var req policyRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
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

func (m *Module) handleListUsers(c *gin.Context) {
	users, err := m.UsersWithRoles(c.Request.Context())
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"users": users})
}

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

func (m *Module) handleAssignUserRole(c *gin.Context) {
	userID := c.Param("id")
	var req assignRoleRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid JSON body"})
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

func (m *Module) handleUnassignUserRole(c *gin.Context) {
	userID := c.Param("id")
	role := c.Param("role")
	if err := m.UnassignRole(c.Request.Context(), userID, role); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	roles, _ := m.UserRoles(c.Request.Context(), userID)
	c.JSON(http.StatusOK, gin.H{"user_id": userID, "roles": roles})
}
