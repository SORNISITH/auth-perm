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

// StandardRoles:
//
//	perms := authperm.New(authperm.Config{Roles: authperm.StandardRoles(), DefaultRole: authperm.RoleUser, GuestRole: authperm.RoleGuest})
//
// root   *:*
// admin  *:view,create,edit,delete  perm:manage
// user   *:view,create              (edit/delete own via owner)
// owner  *:view,edit,delete         (RequireOwner / CanOwn)
// guest  *:view                     (not logged in, Config.GuestRole)
//
// Custom:
//
//	roles := append(authperm.StandardRoles(), authperm.Role{Name: "editor", Inherits: []string{authperm.RoleUser},
//		Permissions: []authperm.Permission{{Object: "posts", Action: authperm.ActEdit}}})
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
