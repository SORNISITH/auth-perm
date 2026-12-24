package authperm

import "strings"

const (
	ActView   = "view"   // GET HEAD OPTIONS
	ActCreate = "create" // POST
	ActEdit   = "edit"   // PUT PATCH
	ActDelete = "delete" // DELETE
	ActManage = "manage" // /api/perm/* (roles, policies, user roles)
	ActAll    = "*"
)

const (
	RoleRoot  = "root"
	RoleAdmin = "admin"
	RoleUser  = "user"
	RoleGuest = "guest"
	RoleOwner = "owner" // dynamic: applies only when user owns the resource, never assign
)

// StandardRoles [Public]: returns the root, admin, owner, user and guest roles.
func StandardRoles() []Role {
	on := func(obj string, acts ...string) []Permission {
		out := make([]Permission, 0, len(acts))
		for _, a := range acts {
			out = append(out, Permission{Object: obj, Action: a})
		}
		return out
	}
	return []Role{
		{Name: RoleGuest, Description: "Not logged in: view", Permissions: on("*", ActView)},
		{Name: RoleUser, Description: "Logged in: view, create; edit/delete own", Permissions: on("*", ActView, ActCreate)},
		{Name: RoleOwner, Description: "Owner of a resource: view, edit, delete", Permissions: on("*", ActView, ActEdit, ActDelete)},
		{Name: RoleAdmin, Description: "All resources, manage users and roles",
			Permissions: append(on("*", ActView, ActCreate, ActEdit, ActDelete), Permission{Object: "perm", Action: ActManage})},
		{Name: RoleRoot, Description: "Everything", Permissions: on("*", ActAll)},
	}
}

// expandAction [Private]: converts an old action to one or more current actions.
func expandAction(act string) []string {
	switch strings.ToLower(strings.TrimSpace(act)) {
	case "read":
		return []string{ActView}
	case "write":
		return []string{ActCreate, ActEdit}
	default:
		return []string{strings.TrimSpace(act)}
	}
}

// checkAction [Private]: converts an old action to one current action.
func checkAction(act string) string {
	switch strings.ToLower(strings.TrimSpace(act)) {
	case "read":
		return ActView
	case "write":
		return ActEdit
	default:
		return strings.TrimSpace(act)
	}
}
