# auth-perm

## Configuration

```go
perms := authperm.New(authperm.Config{
	Router:    router,
	Auth:      auth,
	DB:        connector.DB,
	Dialect:   connector.Dialect,
	Roles:     authperm.StandardRoles("docs", "orders"),
	Admins:    []string{"root@example.com"},
	AdminRole: authperm.RoleSuperAdmin,
})
router.Use(perms.KeepAdmins())
if err := perms.Init(); err != nil {
	log.Fatal(err)
}
```

### `authperm.Config`

| Field | Type | Default / Notes |
| --- | --- | --- |
| `Router` | `gin.IRouter` | set -> mounts `/api/perm/*` |
| `Auth` | `authapi.Authenticator` | auth-api module |
| `DB` | `*sql.DB` | shared connection |
| `Dialect` | `Dialect` | `sqlite`, `postgres`, `mysql` |
| `DSN` | `string` | `"auth.db"` when `DB` is nil |
| `Roles` | `[]Role` | seeded on `Init` |
| `Admins` | `[]string` | emails -> `AdminRole` |
| `AdminRole` | `string` | `"admin"` |
| `Prefix` | `string` | `"/api/perm"` |
| `DisableRoutes` | `bool` | `false` |
| `RulesTable` / `RolesTable` / `UsersTable` | `string` | `perm_rules` / `perm_roles` / `auth_users` |
| `Users` | `UserDirectory` | SQL `auth_users` |
| `VerifyUsers` | `bool` | `AssignRole` checks user exists |
| `ModelText` | `string` | `DefaultModelText` |
| `OnUnauthorized` / `OnForbidden` | `gin.HandlerFunc` | JSON 401 / 403 |
| `SkipAutoMigrate` | `bool` | `false` |

## Standard roles

| role | inherits | permissions |
| --- | --- | --- |
| superadmin | - | `*:*` |
| admin | manager | `perm,settings,billing:*` `audit:read` |
| manager | editor, moderator | `users:*` `reports:*` |
| editor | author | `<res>:delete` `media:*` |
| author | viewer | `<res>:write` `media:read,write` |
| moderator | viewer | `comments:*` `users,reports:read` |
| support | viewer | `users:read,write` `reports:read` |
| billing | viewer | `billing:*` `reports:read` |
| auditor | viewer | `users,perm,settings,reports,audit:read` |
| viewer | - | `<res>:read` `comments:read` |

Actions: `read` (GET) `write` (POST/PUT/PATCH) `delete` (DELETE) `*`.

## Custom

```go
roles := append(authperm.StandardRoles("docs"),
	authperm.Role{Name: "intern", Inherits: []string{authperm.RoleViewer}},
	authperm.Role{Name: "sales", Inherits: []string{authperm.RoleViewer},
		Permissions: []authperm.Permission{{Object: "orders", Action: authperm.ActAll}}},
)

router.GET("/api/docs", perms.RequireAccess("docs"), h)
router.DELETE("/api/docs/:id", perms.Require("docs", "delete"), h)
router.GET("/api/admin", perms.RequireRole("admin"), h)
router.GET("/api/report", perms.RequireAny(authperm.Permission{Object: "reports", Action: "read"}), h)
router.Any("/api/x/*path", perms.RequireRoute(), h)
```

## API

- `authperm.New(config Config) *Module`
- `(m *Module) Init() error` / `InitContext(ctx) error`
- `authperm.StandardRoles(resources ...string) []Role`
- `(m *Module) Seed(ctx, roles ...Role) error`
- `(m *Module) KeepAdmins() gin.HandlerFunc`
- `(m *Module) AddRole` / `DeleteRole` / `ListRoles`
- `(m *Module) Grant(ctx, subject, obj, act)` / `Revoke`
- `(m *Module) AssignRole(ctx, userID, role)` / `AssignRoleByEmail` / `UnassignRole`
- `(m *Module) UserRoles` / `RoleUsers` / `UserPermissions` / `RolePermissions` / `UsersWithRoles`
- `(m *Module) Can(sub, obj, act) bool` / `CanRead` / `CanWrite` / `Enforce`
- `(m *Module) Require` / `RequireAccess` / `RequireRoute` / `RequireAny` / `RequireAll` / `RequireRole`
- `authperm.CurrentUser(c *gin.Context) (User, bool)`
- `(m *Module) Enforcer() *casbin.SyncedEnforcer`

## Endpoints

Under `Prefix` (default `/api/perm`):

| Method | Path | Needs |
| --- | --- | --- |
| `GET` | `/me` | login |
| `POST` | `/check` | login |
| `GET` | `/roles` | `perm:read` |
| `POST` | `/roles` | `perm:write` |
| `DELETE` | `/roles/:role` | `perm:write` |
| `POST` / `DELETE` | `/policies` | `perm:write` |
| `GET` | `/users` | `perm:read` |
| `GET` | `/users/:id/roles` | `perm:read` |
| `POST` | `/users/:id/roles` | `perm:write` |
| `DELETE` | `/users/:id/roles/:role` | `perm:write` |
