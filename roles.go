package authperm

// Actions (ActionForMethod: GET=read, POST/PUT/PATCH=write, DELETE=delete).
const (
	ActRead   = "read"
	ActWrite  = "write"
	ActDelete = "delete"
	ActAll    = "*"
)

// Objects used by StandardRoles. "perm" guards the built-in /api/perm routes.
const (
	ObjContent  = "content"
	ObjMedia    = "media"
	ObjComments = "comments"
	ObjUsers    = "users"
	ObjPerm     = "perm"
	ObjSettings = "settings"
	ObjReports  = "reports"
	ObjAudit    = "audit"
	ObjBilling  = "billing"
)

// Role names used by StandardRoles.
const (
	RoleSuperAdmin = "superadmin"
	RoleAdmin      = "admin"
	RoleManager    = "manager"
	RoleEditor     = "editor"
	RoleAuthor     = "author"
	RoleModerator  = "moderator"
	RoleSupport    = "support"
	RoleBilling    = "billing"
	RoleAuditor    = "auditor"
	RoleViewer     = "viewer"
)

// StandardRoles:
//
//	perms := authperm.New(authperm.Config{Roles: authperm.StandardRoles("docs", "orders")}) // default resource: "content"
//	router.GET("/api/docs", perms.RequireAccess("docs"), h)
//
// superadmin  *:*
// admin       manager + perm,settings,billing:* audit:read
// manager     editor + moderator + users:* reports:*
// editor      author + resources:delete media:*
// author      viewer + resources:write media:read,write
// moderator   viewer + comments:* users:read reports:read
// support     viewer + users:read,write reports:read
// billing     viewer + billing:* reports:read
// auditor     viewer + users,perm,settings,reports,audit:read
// viewer      resources:read comments:read
//
// Custom:
//
//	roles := append(authperm.StandardRoles("docs"), authperm.Role{Name: "intern", Inherits: []string{authperm.RoleViewer}})
func StandardRoles(resources ...string) []Role {
	if len(resources) == 0 {
		resources = []string{ObjContent}
	}
	on := func(acts []string, objs ...string) []Permission {
		var out []Permission
		for _, o := range objs {
			for _, a := range acts {
				out = append(out, Permission{Object: o, Action: a})
			}
		}
		return out
	}
	r := []string{ActRead}
	rw := []string{ActRead, ActWrite}
	all := []string{ActAll}
	join := func(lists ...[]Permission) []Permission {
		var out []Permission
		for _, l := range lists {
			out = append(out, l...)
		}
		return out
	}
	return []Role{
		{Name: RoleViewer, Description: "Read content",
			Permissions: join(on(r, resources...), on(r, ObjComments))},
		{Name: RoleAuthor, Description: "Create and edit content", Inherits: []string{RoleViewer},
			Permissions: join(on([]string{ActWrite}, resources...), on(rw, ObjMedia))},
		{Name: RoleEditor, Description: "Publish and delete content", Inherits: []string{RoleAuthor},
			Permissions: join(on([]string{ActDelete}, resources...), on(all, ObjMedia))},
		{Name: RoleModerator, Description: "Moderate comments and users", Inherits: []string{RoleViewer},
			Permissions: join(on(all, ObjComments), on(r, ObjUsers, ObjReports))},
		{Name: RoleSupport, Description: "Help users", Inherits: []string{RoleViewer},
			Permissions: join(on(rw, ObjUsers), on(r, ObjReports))},
		{Name: RoleBilling, Description: "Manage billing", Inherits: []string{RoleViewer},
			Permissions: join(on(all, ObjBilling), on(r, ObjReports))},
		{Name: RoleAuditor, Description: "Read-only compliance access", Inherits: []string{RoleViewer},
			Permissions: on(r, ObjUsers, ObjPerm, ObjSettings, ObjReports, ObjAudit)},
		{Name: RoleManager, Description: "Manage team, content and reports", Inherits: []string{RoleEditor, RoleModerator},
			Permissions: on(all, ObjUsers, ObjReports)},
		{Name: RoleAdmin, Description: "Manage app, roles and settings", Inherits: []string{RoleManager},
			Permissions: join(on(all, ObjPerm, ObjSettings, ObjBilling), on(r, ObjAudit))},
		{Name: RoleSuperAdmin, Description: "Full access",
			Permissions: on(all, "*")},
	}
}
