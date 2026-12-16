# auth-perm

Casbin RBAC permission engine for Gin: roles, policies, SQL persistence, auth-api user integration, and route middleware.

## Main points

- Casbin RBAC: roles, role hierarchy, `keyMatch2`, wildcard (`*`) on object/action.
- SQL store: `perm_rules`, `perm_roles` (sqlite/postgres/mysql), AutoMigrate on Init.
- auth-api integration: `authapi.Authenticator`, `auth_users` via `UserDirectory`.
- Gin middleware: `Require`, `RequireAccess`, `RequireRoute`, `RequireAny`, `RequireAll`, `RequireRole`.
- HTTP endpoints under `Prefix` (default `/api/perm`): `/me`, `/check`, roles, policies, users.

## Init

```go
perms := authperm.New(authperm.Config{
	Router:  router,
	Auth:    authModule,
	DB:      connector.DB,
	Dialect: authperm.Dialect(connector.Dialect),
})
if err := perms.Init(); err != nil {
	log.Fatal(err)
}
```

## Key API

- `AddRole`, `DeleteRole`, `ListRoles`
- `Grant(subject, obj, act)`, `Revoke(subject, obj, act)`
- `AssignRole(userID/ByEmail, role)`, `UnassignRole`
- `Enforce(subject, obj, act)`, `Can(subject, obj, act)`, `CanRead/CanWrite`

## Middleware usage

```go
router.GET("/api/docs/items", perms.RequireAccess("docs"), listDocsHandler)
router.DELETE("/api/docs/items/:id", perms.Require("docs", "delete"), deleteDocsHandler)
router.GET("/api/admin/panel", perms.RequireRole("admin"), adminHandler)
```
