# auth-perm: Roles and permissions for Go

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
| `RootRole` | `string` | `"root"` |
| `LoginURL` | `string` | auth-api login page |
| `RefreshURL` | `string` | auth-api refresh route (UI renews expired session) |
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
- `(m *Module) UIHandler() gin.HandlerFunc`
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

Old `read` / `write` -> `view` / `create`+`edit` (auto).

## Manager UI

- **Users**: search, role filter, add, edit, reset password, remove, role dropdown per row, bulk select (add role, remove role, remove users).
- **Roles**: list, create, delete, permission table (object × action), members add/remove.

Root only: root/admin roles, built-in roles, admin/root users, `manage` / `*` grants. `root` role is permanent. Nobody deletes self or the last root.

Single page:

```go
router.GET("/admin/roles", perms.UIHandler()) // also served at {Prefix}/ui
```

Inside any page:

```html
<perm-manager api="/api/perm" login="/auth/login" refresh="/auth/api/refresh" tab="users"></perm-manager>
<script type="module" src="/api/perm/ui/perm-manager.js"></script>
```

| Attribute | Default |
| --- | --- |
| `api` | script folder parent (`/api/perm`) |
| `login` | `Config.LoginURL` on page, none in component |
| `refresh` | `Config.RefreshURL` on page, none in component |
| `tab` | `users` \| `roles` |
| `theme` | `auto` \| `light` \| `dark` |

Theme:

```css
perm-manager { --pm-primary: #0969da; --pm-accent: #0969da; --pm-radius: 4px; --pm-font: Inter, sans-serif; }
/* --pm-bg --pm-subtle --pm-hover --pm-selected --pm-text --pm-muted --pm-border --pm-danger */
```

Off: `Config{DisableUI: true}`.

| Who | Users | Roles |
| --- | --- | --- |
| root | add / edit / delete / reset any user, assign any role | all roles, grant any action |
| admin | same, except admin/root users (locked) and admin/root roles | custom roles only, grant own actions (no `manage`, `*`) |
| other | No access | No access |

## Usage by role

Example app: `posts`, `comments`, `accounts`.

```go
postOwner := func(c *gin.Context) (string, error) { return db.PostAuthorID(c.Param("id")) }
commentOwner := func(c *gin.Context) (string, error) { return db.CommentAuthorID(c.Param("id")) }
```

Assign:

```go
perms.AssignRoleByEmail(ctx, "ann@example.com", "editor")
// more: ## Manage roles & permissions
```

### guest (not logged in)

```go
router.GET("/api/posts", perms.RequireAccess("posts"), listPosts)   // ✓
router.POST("/api/posts", perms.RequireAccess("posts"), createPost) // 401
```

### user (logged in)

```go
router.POST("/api/posts", perms.RequireAccess("posts"), createPost)       // ✓
router.POST("/api/comments", perms.RequireAccess("comments"), addComment) // ✓

func createPost(c *gin.Context) {
	u, _ := authperm.CurrentUser(c)
	c.JSON(201, db.CreatePost(u.ID, c.PostForm("title"))) // save owner id
}
```

### owner (dynamic, never assign)

```go
router.PUT("/api/posts/:id", perms.RequireOwner("posts", postOwner), editPost)      // author ✓, other 403
router.DELETE("/api/posts/:id", perms.RequireOwner("posts", postOwner), deletePost) // author ✓

if !perms.CanOwn(u.ID, post.AuthorID, "posts", authperm.ActEdit) { // in handler
	c.AbortWithStatus(403)
	return
}
```

### editor (custom: any post)

```go
authperm.Role{Name: "editor", Inherits: []string{authperm.RoleUser}, Permissions: []authperm.Permission{
	{Object: "posts", Action: authperm.ActEdit},
	{Object: "posts", Action: authperm.ActDelete},
}}

router.PUT("/api/posts/:id", perms.RequireOwner("posts", postOwner), editPost) // ✓ any post
```

### moderator (custom: any comment)

```go
authperm.Role{Name: "moderator", Inherits: []string{authperm.RoleUser}, Permissions: []authperm.Permission{
	{Object: "comments", Action: authperm.ActEdit},
	{Object: "comments", Action: authperm.ActDelete},
}}

router.DELETE("/api/comments/:id", perms.RequireOwner("comments", commentOwner), deleteComment) // ✓ any
router.DELETE("/api/posts/:id", perms.RequireOwner("posts", postOwner), deletePost)            // own only
```

### support (custom: private accounts)

```go
authperm.Role{Name: "support", Inherits: []string{authperm.RoleUser}, Permissions: []authperm.Permission{
	{Object: "accounts", Action: authperm.ActManage},
}}

router.GET("/api/accounts", perms.Require("accounts", authperm.ActManage), listAccounts)         // ✓ support, root
router.POST("/api/accounts/:id/reset", perms.Require("accounts", authperm.ActManage), resetPass) // ✓
```

### admin

```go
router.DELETE("/api/posts/:id", perms.RequireOwner("posts", postOwner), deletePost) // ✓ any
router.GET("/api/admin/stats", perms.RequireRole(authperm.RoleAdmin, authperm.RoleRoot), stats)
// GET /api/perm/users, POST /api/perm/users/:id/roles ...
// accounts:manage -> add {Object: "accounts", Action: authperm.ActManage} to admin
```

### root

```go
router.POST("/api/system/backup", perms.Require("system", "backup"), backup)          // root only
router.POST("/api/settings", perms.Require("settings", authperm.ActManage), saveSettings) // root only
```

### Test

```bash
curl -X PUT -H "Authorization: Bearer $TOKEN" localhost:7273/api/posts/1 -d '{"title":"x"}'
# 200 allowed · 401 not logged in · 403 no permission
```

### Rules

| Need | Use |
| --- | --- |
| public read | `RequireAccess(obj)` (guest, user have `*:view`) |
| private data | `Require(obj, ActManage)` or `RequireRole(...)` |
| edit/delete own | `RequireOwner(obj, ownerOf)` (staff pass too) |
| read-only accounts | no `DefaultRole`, assign `user` on sign-up |
| ban | disable account in auth-api (roles only allow, never deny) |

## Manage roles & permissions

Go: `ctx := c.Request.Context()` (or `context.Background()`). HTTP: `/api/perm/*`, needs `perm:manage` (admin, root).

```bash
api() { curl -s -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" "$@"; }
TOKEN=$(curl -s -H "Accept: application/json" -d "email=root@example.com&password=..." localhost:7273/auth/api/login | jq -r .token)
USER_ID=$(api localhost:7273/api/perm/users | jq -r '.users[] | select(.email=="ann@example.com") | .id')
```

### Assign role to user

```go
perms.AssignRoleByEmail(ctx, "ann@example.com", "editor")
perms.AssignRole(ctx, userID, "editor")
```
```bash
api -X POST localhost:7273/api/perm/users/$USER_ID/roles -d '{"role":"editor"}'
# {"user_id":"...","roles":["editor"]}
```

### Remove role from user

```go
perms.UnassignRole(ctx, userID, "editor")
```
```bash
api -X DELETE localhost:7273/api/perm/users/$USER_ID/roles/editor
```

### List users / user roles

```go
users, _ := perms.UsersWithRoles(ctx) // []UserSummary{ID, Email, Roles, Permissions}
roles, _ := perms.UserRoles(ctx, userID)
ids, _ := perms.RoleUsers(ctx, "editor")
```
```bash
api localhost:7273/api/perm/users
api localhost:7273/api/perm/users/$USER_ID/roles
```

### Add / edit / delete user

```bash
api -X POST localhost:7273/api/perm/users -d '{"email":"ann@example.com","username":"ann","password":"secret123","roles":["editor"]}'
api -X PATCH localhost:7273/api/perm/users/$USER_ID -d '{"email":"ann@example.com","username":"ann"}'
api -X PUT localhost:7273/api/perm/users/$USER_ID/password -d '{"password":"newsecret1"}' # signs user out
api -X DELETE localhost:7273/api/perm/users/$USER_ID                                     # also removes roles
```
```go
u, _ := auth.AdminCreateUser(ctx, "ann@example.com", "ann", "secret123")
_ = perms.AssignRole(ctx, u.ID, "editor")
```

### Create role

```go
perms.Seed(ctx, authperm.Role{
	Name:        "editor",
	Description: "Edit any post",
	Inherits:    []string{authperm.RoleUser},
	Permissions: []authperm.Permission{{Object: "posts", Action: authperm.ActEdit}},
})
```
```bash
api -X POST localhost:7273/api/perm/roles \
  -d '{"name":"editor","description":"Edit any post","inherits":["user"],"permissions":[{"object":"posts","action":"edit"}]}'
```

### Delete role

```go
perms.DeleteRole(ctx, "editor") // also removes it from users
```
```bash
api -X DELETE localhost:7273/api/perm/roles/editor
```

### Grant / revoke permission

```go
perms.Grant(ctx, "editor", "posts", authperm.ActDelete)  // role
perms.Grant(ctx, userID, "reports", authperm.ActView)    // single user
perms.Revoke(ctx, "editor", "posts", authperm.ActDelete)
```
```bash
api -X POST   localhost:7273/api/perm/policies -d '{"subject":"editor","object":"posts","action":"delete"}'
api -X DELETE localhost:7273/api/perm/policies -d '{"subject":"editor","object":"posts","action":"delete"}'
```

### List roles

```go
roles, _ := perms.ListRoles(ctx)            // []Role{Name, Permissions, Inherits}
p, _ := perms.RolePermissions(ctx, "editor")
```
```bash
api localhost:7273/api/perm/roles
```

### Check

```go
perms.Can(userID, "posts", authperm.ActEdit)
perms.CanOwn(userID, post.AuthorID, "posts", authperm.ActEdit)
all, _ := perms.UserPermissions(ctx, userID)
```
```bash
api localhost:7273/api/perm/me                                                   # my roles + permissions
api -X POST localhost:7273/api/perm/check -d '{"object":"posts","action":"edit"}' # me
api -X POST localhost:7273/api/perm/check -d '{"subject":"'$USER_ID'","object":"posts","action":"edit"}' # other (manage)
```

### Auto role on sign-up

```go
// Config{DefaultRole: authperm.RoleUser}                 -> all logged-in users, no DB write
// Config{Admins: []string{"a@example.com"}, AdminRole: "root"} + router.Use(perms.KeepAdmins())
```
