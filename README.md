# auth-perm: Roles and permissions for Go

**[Example](https://sornisith.github.io/example/auth-perm)**

Decides who may view, create, edit or delete what in a Gin app. It has ready roles (root, admin, user, guest), lets users manage their own items, and includes a web page to manage users and roles. Works with `auth-api`.

## Configuration

```go
perms := authperm.New(authperm.Config{
	Router:      router,
	Auth:        auth,
	DB:          connector.DB,
	Dialect:     connector.Dialect,
	Roles:       authperm.StandardRoles(),
	DefaultRole: authperm.RoleUser,  // every logged-in user
	GuestRole:   authperm.RoleGuest, // not logged in
	Admins:      []string{"root@example.com"},
	AdminRole:   authperm.RoleRoot,
})
router.Use(perms.KeepAdmins())
if err := perms.Init(); err != nil {
	log.Fatal(err)
}

_, err := auth.AdminCreateUser(ctx, "root@example.com", "root", password) // once: this email cannot sign up

router.GET("/api/posts", perms.RequireAccess("posts"), list)     // view
router.POST("/api/posts", perms.RequireAccess("posts"), create)  // create
router.PUT("/api/posts/:id", perms.RequireOwner("posts", ownerOf), edit)
router.DELETE("/api/posts/:id", perms.RequireOwner("posts", ownerOf), remove)

func ownerOf(c *gin.Context) (string, error) { return db.PostAuthorID(c.Param("id")) }
```

### `authperm.Config`

| Field | Type | Default / Notes |
| --- | --- | --- |
| `Router` | `gin.IRouter` | set -> mounts `/api/perm/*` |
| `Auth` | `authapi.Authenticator` | auth-api module |
| `DB` | `*sql.DB` | shared connection |
| `Dialect` | `Dialect` | `sqlite`, `postgres`, `mysql` |
| `DSN` | `string` | `"auth.db"` when `DB` is nil |
| `Roles` | `[]Role` | seeded once on `Init`; later changes: `Seed` |
| `DefaultRole` | `string` | `""` (`RoleUser` -> all logged-in users) |
| `GuestRole` | `string` | `""` -> 401 when not logged in |
| `OwnerRole` | `string` | `"owner"` |
| `Admins` | `[]string` | emails -> `AdminRole`; cannot sign up with `auth-api`, create with `AdminCreateUser`; with your own `Auth`, block their sign-up yourself |
| `AdminRole` | `string` | `"admin"` |
| `Prefix` | `string` | `"/api/perm"` |
| `DisableRoutes` | `bool` | `false` |
| `RulesTable` / `RolesTable` / `UsersTable` | `string` | `perm_rules` / `perm_roles` / `auth_users` |
| `Users` | `UserDirectory` | SQL `auth_users` |
| `VerifyUsers` | `bool` | `AssignRole` checks user exists |
| `ModelText` | `string` | role based model |
| `OnUnauthorized` / `OnForbidden` | `gin.HandlerFunc` | JSON 401 / 403 |
| `SkipAutoMigrate` | `bool` | `false` |
| `RootRole` | `string` | `"root"` |
| `LoginURL` | `string` | auth-api login page |
| `RefreshURL` | `string` | auth-api refresh route (UI renews expired session) |
| `UI` | `authperm.Frontend` | page from `auth-perm-ui` on `{Prefix}/ui` |
| `DisableUI` | `bool` | `false` |
| `UserAdmin` | `authapi.UserAdmin` | `Auth` if it implements it (auth-api does) |

## Custom

```go
roles := append(authperm.StandardRoles(),
	authperm.Role{Name: "editor", Inherits: []string{authperm.RoleUser},
		Permissions: []authperm.Permission{{Object: "posts", Action: authperm.ActEdit}}},
)

perms.CanOwn(user.ID, post.AuthorID, "posts", authperm.ActEdit) // in handlers / services
perms.Require("posts", authperm.ActDelete)
perms.RequireRole(authperm.RoleAdmin)
perms.Grant(ctx, authperm.RoleUser, "comments", authperm.ActEdit)
```

Other routers (Gin is recommended):

```go
mux.Handle("/posts/", authapi.Wrap(h, auth.RequireAuth(), perms.Require("posts", authperm.ActEdit)))
```

- `RequireOwner` in `Wrap`: `c.Param` is empty, read the ID from `c.Request`, for example `c.Request.PathValue("id")`.

## API

- `authperm.New(config Config) *Module`
- `(m *Module) Init() error` / `InitContext(ctx) error`
- `authperm.StandardRoles() []Role`
- `(m *Module) Seed(ctx, roles ...Role) error`
- `(m *Module) KeepAdmins() gin.HandlerFunc`
- `authperm.Frontend` interface: `Mount(router gin.IRouter, config FrontendConfig) error`
- `(m *Module) IsRoot(userID string) bool`
- `(m *Module) AddRole` / `DeleteRole` / `ListRoles`
- `(m *Module) Grant(ctx, subject, obj, act)` / `Revoke`
- `(m *Module) AssignRole(ctx, userID, role)` / `AssignRoleByEmail` / `UnassignRole`
- `(m *Module) UserRoles` / `RoleUsers` / `UserPermissions` / `RolePermissions` / `UsersWithRoles`
- `(m *Module) Can(sub, obj, act) bool` / `CanOwn(userID, ownerID, obj, act) bool` / `Enforce`
- `(m *Module) Require` / `RequireAccess` / `RequireOwner` / `RequireRoute` / `RequireAny` / `RequireAll` / `RequireRole`
- `authperm.CurrentUser(c *gin.Context) (User, bool)`
- `authperm.Authorizer` interface: `Require(obj, act string) gin.HandlerFunc`; use it in your module, so any permission module fits
- `(m *Module) Enforcer() *casbin.SyncedEnforcer`

## Endpoints

Under `Prefix` (default `/api/perm`):

| Method | Path | Needs |
| --- | --- | --- |
| `GET` | `/ui` | page (UI checks access) |
| `GET` | `/ui/perm-manager.js` | component |
| `GET` | `/me` | login |
| `POST` | `/check` | login |
| `GET` | `/roles` | `perm:manage` |
| `POST` | `/roles` | `perm:manage` |
| `DELETE` | `/roles/:role` | `perm:manage` |
| `POST` / `DELETE` | `/policies` | `perm:manage` |
| `GET` | `/users` | `perm:manage` |
| `GET` | `/users/:id/roles` | `perm:manage` |
| `POST` | `/users/:id/roles` | `perm:manage` |
| `DELETE` | `/users/:id/roles/:role` | `perm:manage` |
| `POST` | `/users` | `perm:manage` + `UserAdmin` |
| `PATCH` | `/users/:id` | `perm:manage` + `UserAdmin` |
| `PUT` | `/users/:id/password` | `perm:manage` + `UserAdmin` |
| `DELETE` | `/users/:id` | `perm:manage` + `UserAdmin` |

## Standard roles

| role | view | create | edit | delete | manage roles |
| --- | :-: | :-: | :-: | :-: | :-: |
| root | ✓ | ✓ | ✓ | ✓ | ✓ (+ any action) |
| admin | ✓ | ✓ | ✓ | ✓ | ✓ |
| owner | ✓ | - | own | own | - |
| user | ✓ | ✓ | own | own | - |
| guest | ✓ | - | - | - | - |

`own` = only when `RequireOwner` / `CanOwn` owner id == user id.

| HTTP | action |
| --- | --- |
| GET HEAD OPTIONS | `view` |
| POST | `create` |
| PUT PATCH | `edit` |
| DELETE | `delete` |
| `/api/perm/*` | `perm:manage` |

## Manager UI

Page from [`auth-perm-ui`](https://github.com/SORNISITH/auth-perm-ui), on `{Prefix}/ui`:

```go
authperm.Config{UI: authpermui.New(authpermui.Config{Prefix: "/admin/roles", Theme: "dark"})}
authperm.Config{UI: myPage}      // implements authperm.Frontend
authperm.Config{DisableUI: true} // no page
```

Root only: root/admin roles, built-in roles, admin/root users, `manage` / `*` grants. `root` role is permanent. The API never deletes self or the last root; `authapi.Config{EnableAccount: true}` lets a user delete the own account, but not the last root.

| Who | Users | Roles |
| --- | --- | --- |
| root | add / edit / delete / reset any user, assign any role | all roles, grant any action |
| admin | same, except admin/root users (locked) and admin/root roles | custom roles only, grant own actions (no `manage`, `*`) |
| other | No access | No access |

## What to use

| Need | Use |
| --- | --- |
| public read | `RequireAccess(obj)` (guest, user have `*:view`) |
| private data | `Require(obj, ActManage)` or `RequireRole(...)` |
| edit/delete own | `RequireOwner(obj, ownerOf)` (staff pass too) |
| read-only accounts | no `DefaultRole`, assign `user` on sign-up |
| ban | disable account in auth-api (roles only allow, never deny) |

```go
func createPost(c *gin.Context) {
	u, _ := authperm.CurrentUser(c)
	c.JSON(201, db.CreatePost(u.ID, c.PostForm("title"))) // save the owner ID
}

router.GET("/api/accounts", perms.Require("accounts", authperm.ActManage), listAccounts) // root, and roles with this permission
router.GET("/api/stats", perms.RequireRole(authperm.RoleAdmin, authperm.RoleRoot), stats)
router.POST("/api/system/backup", perms.Require("system", "backup"), backup)             // root only
```

## Manage roles & permissions

```go
perms.AssignRoleByEmail(ctx, "ann@example.com", "editor")
perms.AssignRole(ctx, userID, "editor")
perms.UnassignRole(ctx, userID, "editor")
perms.Seed(ctx, authperm.Role{Name: "editor", Inherits: []string{authperm.RoleUser}, Permissions: []authperm.Permission{{Object: "posts", Action: authperm.ActEdit}}})
perms.DeleteRole(ctx, "editor")                         // also removes it from users
perms.Grant(ctx, "editor", "posts", authperm.ActDelete) // role
perms.Grant(ctx, userID, "reports", authperm.ActView)   // single user
perms.Revoke(ctx, "editor", "posts", authperm.ActDelete)

users, _ := perms.UsersWithRoles(ctx) // []UserSummary{ID, Email, Roles, Permissions}
all, _ := perms.UserPermissions(ctx, userID)
```

The same over HTTP, needs `perm:manage` (admin, root):

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" "$@"; }
P=localhost:7273/api/perm
TOKEN=$(curl -s -H "Accept: application/json" -d "email=root@example.com&password=..." localhost:7273/auth/api/login | jq -r .token)
USER_ID=$(api $P/users | jq -r '.users[] | select(.email=="ann@example.com") | .id')

api -X POST   $P/users/$USER_ID/roles -d '{"role":"editor"}'
api -X DELETE $P/users/$USER_ID/roles/editor
api -X POST   $P/users -d '{"email":"ann@example.com","username":"ann","password":"secret123","roles":["editor"]}'
api -X PATCH  $P/users/$USER_ID -d '{"email":"ann@example.com","username":"ann"}'
api -X PUT    $P/users/$USER_ID/password -d '{"password":"newsecret1"}' # signs user out
api -X DELETE $P/users/$USER_ID                                         # also removes roles
api -X POST   $P/roles -d '{"name":"editor","description":"Edit any post","inherits":["user"],"permissions":[{"object":"posts","action":"edit"}]}'
api -X DELETE $P/roles/editor
api -X POST   $P/policies -d '{"subject":"editor","object":"posts","action":"delete"}' # -X DELETE takes it back
api $P/me                                                                              # own roles and permissions, for every user
api -X POST   $P/check -d '{"object":"posts","action":"edit"}'                         # "subject": another user, needs perm:manage
```
