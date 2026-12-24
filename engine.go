package authperm

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	"github.com/gin-gonic/gin"
)

type Config struct {
	Router          gin.IRouter           // set -> mounts Prefix routes
	Auth            authapi.Authenticator // auth-api module
	DB              *sql.DB               // shared connection
	Dialect         Dialect               // "sqlite" (default) | "postgres" | "mysql"
	DSN             string                // "auth.db" when DB is nil
	DriverName      string
	RulesTable      string        // "perm_rules"
	RolesTable      string        // "perm_roles"
	UsersTable      string        // "auth_users"
	Users           UserDirectory // default SQL UsersTable
	VerifyUsers     bool          // AssignRole checks user exists
	SkipAutoMigrate bool
	Prefix          string // "/api/perm"
	DisableRoutes   bool
	ModelText       string          // DefaultModelText
	OnUnauthorized  gin.HandlerFunc // JSON 401
	OnForbidden     gin.HandlerFunc // JSON 403

	// Roles: authperm.StandardRoles() // seeded once; later changes: perms.Seed(ctx, role)
	Roles []Role
	// Admins: []string{"root@example.com"}  -> gets AdminRole on Init and via KeepAdmins()
	Admins []string
	// AdminRole: "admin" (default)
	AdminRole string
	// DefaultRole: authperm.RoleUser -> every logged-in user
	DefaultRole string
	// GuestRole: authperm.RoleGuest -> not logged in (else 401)
	GuestRole string
	// OwnerRole: "owner" (default) -> RequireOwner / CanOwn
	OwnerRole string
	// RootRole: "root" (default) -> only root changes root/admin/built-in roles
	RootRole string
	// DisableUI: true -> no GET {Prefix}/ui
	DisableUI bool
	// LoginURL: "/auth/login" -> UI sign-in link
	LoginURL string
	// RefreshURL: "/auth/api/refresh" (default from auth-api) -> UI renews expired session
	RefreshURL string
	// UserAdmin: default Auth when it implements authapi.UserAdmin -> add/edit/delete users
	UserAdmin authapi.UserAdmin
}

type Module struct {
	config   Config
	store    *SQLStore
	users    UserDirectory
	enforcer *casbin.SyncedEnforcer
}

// Deprecated: use Module.
type Engine = Module

func New(config Config) *Module {
	return &Module{config: config}
}

func (m *Module) Init() error {
	return m.InitContext(context.Background())
}

func (m *Module) InitContext(ctx context.Context) error {
	c := &m.config
	dialect, err := ParseDialect(string(c.Dialect))
	if err != nil {
		return err
	}
	c.Dialect = dialect

	db := c.DB
	ownsDB := false
	if db == nil {
		driverName := strings.TrimSpace(c.DriverName)
		if driverName == "" {
			switch dialect {
			case SQLite:
				driverName = "sqlite"
			case MySQL:
				driverName = "mysql"
			case PostgreSQL:
				driverName = "postgres"
			}
		}
		dsn := strings.TrimSpace(c.DSN)
		if dsn == "" {
			if dialect != SQLite {
				return fmt.Errorf("perm: DB or DSN is required for %s", dialect)
			}
			dsn = "auth.db"
		}
		if dialect == SQLite {
			dsn = sqlitePragmas(dsn)
		}
		opened, err := sql.Open(driverName, dsn)
		if err != nil {
			return fmt.Errorf("perm: open %s: %w", driverName, err)
		}
		if err := opened.PingContext(ctx); err != nil {
			_ = opened.Close()
			return fmt.Errorf("perm: connect %s: %w", driverName, err)
		}
		db = opened
		ownsDB = true
	}

	store, err := newSQLStore(db, dialect, c.RulesTable, c.RolesTable, ownsDB)
	if err != nil {
		if ownsDB {
			_ = db.Close()
		}
		return err
	}
	if !c.SkipAutoMigrate {
		if err := store.AutoMigrate(ctx); err != nil {
			_ = store.Close()
			return err
		}
	}

	modelText := strings.TrimSpace(c.ModelText)
	if modelText == "" {
		modelText = DefaultModelText
	}
	casbinModel, err := model.NewModelFromString(modelText)
	if err != nil {
		_ = store.Close()
		return fmt.Errorf("perm: parse casbin model: %w", err)
	}
	enforcer, err := casbin.NewSyncedEnforcer(casbinModel, store)
	if err != nil {
		_ = store.Close()
		return fmt.Errorf("perm: init casbin enforcer: %w", err)
	}
	enforcer.EnableAutoSave(true)

	users := c.Users
	if users == nil {
		dir, err := NewSQLUserDirectory(db, dialect, c.UsersTable)
		if err != nil {
			_ = store.Close()
			return err
		}
		users = dir
	}

	if strings.TrimSpace(c.Prefix) == "" {
		c.Prefix = "/api/perm"
	}
	c.Prefix = "/" + strings.Trim(c.Prefix, "/")

	m.store = store
	m.users = users
	m.enforcer = enforcer

	if strings.TrimSpace(c.AdminRole) == "" {
		c.AdminRole = RoleAdmin
	}
	if strings.TrimSpace(c.OwnerRole) == "" {
		c.OwnerRole = RoleOwner
	}
	if strings.TrimSpace(c.RootRole) == "" {
		c.RootRole = RoleRoot
	}
	if am, ok := c.Auth.(*authapi.Module); ok && am != nil {
		if c.RefreshURL == "" && am.RefreshTokenTTL > 0 {
			c.RefreshURL = am.Routes.RefreshBackend
		}
		if c.LoginURL == "" {
			c.LoginURL = am.Routes.LoginPage
		}
	}
	if c.UserAdmin == nil {
		if ua, ok := c.Auth.(authapi.UserAdmin); ok {
			c.UserAdmin = ua
		}
	}
	if err := m.migrateActions(); err != nil {
		return err
	}
	records, err := store.ListRoleRecords(ctx)
	if err != nil {
		return err
	}
	seeded := make(map[string]bool, len(records))
	for _, rec := range records {
		seeded[rec.Name] = true
	}
	for _, role := range c.Roles {
		if seeded[normalizeName(role.Name)] {
			continue // keep changes made at runtime
		}
		if err := m.Seed(ctx, role); err != nil {
			return err
		}
	}
	for _, email := range c.Admins {
		if err := m.AssignRoleByEmail(ctx, email, c.AdminRole); err != nil && !errors.Is(err, ErrUserNotFound) {
			return fmt.Errorf("perm: assign %s to %q: %w", c.AdminRole, email, err)
		}
	}

	if c.Router != nil && !c.DisableRoutes {
		m.RegisterRoutes(c.Router)
	}
	return nil
}

// Seed:
//
//	perms.Seed(ctx, authperm.Role{Name: "editor", Inherits: []string{"user"}, Permissions: []authperm.Permission{{Object: "posts", Action: "edit"}}})
func (m *Module) Seed(ctx context.Context, roles ...Role) error {
	for _, role := range roles {
		if normalizeName(role.Name) == "" {
			return ErrRoleRequired
		}
		for _, p := range role.Permissions {
			if err := m.Grant(ctx, role.Name, p.Object, p.Action); err != nil {
				return fmt.Errorf("perm: grant %s:%s to %q: %w", p.Object, p.Action, role.Name, err)
			}
		}
		for _, parent := range role.Inherits {
			if _, err := m.enforcer.AddGroupingPolicy(normalizeName(role.Name), normalizeName(parent)); err != nil {
				return fmt.Errorf("perm: %q inherits %q: %w", role.Name, parent, err)
			}
		}
		// Last: the record marks the role as fully seeded.
		if err := m.AddRole(ctx, role.Name, role.Description); err != nil {
			return fmt.Errorf("perm: seed role %q: %w", role.Name, err)
		}
	}
	return nil
}

// Close closes the database connection if it was opened by auth-perm.
func (m *Module) Close() error {
	if m.store == nil {
		return nil
	}
	return m.store.Close()
}

// Enforcer exposes the underlying Casbin SyncedEnforcer for advanced rules.
func (m *Module) Enforcer() *casbin.SyncedEnforcer {
	return m.enforcer
}

// Reload reloads Casbin policies from the SQL database.
func (m *Module) Reload(_ context.Context) error {
	if m.enforcer == nil {
		return errors.New("perm: call Init before Reload")
	}
	return m.enforcer.LoadPolicy()
}

// AddRole creates or updates a named role in the database.
func (m *Module) AddRole(ctx context.Context, name, description string) error {
	if err := m.ensureReady(); err != nil {
		return err
	}
	role := normalizeName(name)
	if role == "" {
		return ErrRoleRequired
	}
	return m.store.UpsertRole(ctx, role, strings.TrimSpace(description))
}

// DeleteRole deletes a role, its role permissions, and all user assignments for it.
func (m *Module) DeleteRole(ctx context.Context, name string) error {
	if err := m.ensureReady(); err != nil {
		return err
	}
	role := normalizeName(name)
	if role == "" {
		return ErrRoleRequired
	}
	if _, err := m.enforcer.DeleteRole(role); err != nil {
		return err
	}
	return m.store.DeleteRoleRecord(ctx, role)
}

// ListRoles returns all declared or policy-referenced roles along with their permissions.
func (m *Module) ListRoles(ctx context.Context) ([]Role, error) {
	if err := m.ensureReady(); err != nil {
		return nil, err
	}
	records, err := m.store.ListRoleRecords(ctx)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]Role, len(records))
	order := make([]string, 0, len(records))
	for _, r := range records {
		byName[r.Name] = Role{Name: r.Name, Description: r.Description}
		order = append(order, r.Name)
	}

	allPolicies, err := m.enforcer.GetPolicy()
	if err != nil {
		return nil, err
	}
	for _, p := range allPolicies {
		if len(p) < 3 {
			continue
		}
		sub, obj, act := p[0], p[1], p[2]
		role, ok := byName[sub]
		if !ok {
			role = Role{Name: sub}
			order = append(order, sub)
		}
		role.Permissions = append(role.Permissions, Permission{Object: obj, Action: act})
		byName[sub] = role
	}
	if groups, err := m.enforcer.GetGroupingPolicy(); err == nil {
		for _, g := range groups {
			if len(g) < 2 {
				continue
			}
			if role, ok := byName[g[0]]; ok {
				role.Inherits = append(role.Inherits, g[1])
				byName[g[0]] = role
			}
		}
	}

	roles := make([]Role, 0, len(order))
	for _, name := range order {
		roles = append(roles, byName[name])
	}
	return roles, nil
}

// Grant adds a permission policy (subject, obj, act) to Casbin and persists it to SQL.
// Subject can be a role name or a user ID.
func (m *Module) Grant(ctx context.Context, subject, obj, act string) error {
	if err := m.ensureReady(); err != nil {
		return err
	}
	sub := strings.TrimSpace(subject)
	object := strings.TrimSpace(obj)
	action := strings.TrimSpace(act)
	if sub == "" || object == "" || action == "" {
		return ErrInvalidInput
	}
	for _, a := range expandAction(action) {
		if _, err := m.enforcer.AddPolicy(sub, object, a); err != nil {
			return err
		}
	}
	return nil
}

// Revoke removes a permission policy (subject, obj, act) from Casbin and SQL.
func (m *Module) Revoke(_ context.Context, subject, obj, act string) error {
	if err := m.ensureReady(); err != nil {
		return err
	}
	sub := strings.TrimSpace(subject)
	object := strings.TrimSpace(obj)
	action := strings.TrimSpace(act)
	if sub == "" || object == "" || action == "" {
		return ErrInvalidInput
	}
	for _, a := range expandAction(action) {
		if _, err := m.enforcer.RemovePolicy(sub, object, a); err != nil {
			return err
		}
	}
	return nil
}

// AssignRole assigns a role to a user ID and persists the grouping rule in SQL.
func (m *Module) AssignRole(ctx context.Context, userID, role string) error {
	if err := m.ensureReady(); err != nil {
		return err
	}
	uid := strings.TrimSpace(userID)
	r := normalizeName(role)
	if uid == "" || r == "" {
		return ErrInvalidInput
	}
	if m.config.VerifyUsers && m.users != nil {
		if _, err := m.users.FindUserByID(ctx, uid); err != nil {
			return err
		}
	}
	if err := m.ensureRoleRecord(ctx, r); err != nil {
		return err
	}
	_, err := m.enforcer.AddGroupingPolicy(uid, r)
	return err
}

// AssignRoleByEmail looks up a user in auth-api's users table by email and assigns the role.
func (m *Module) AssignRoleByEmail(ctx context.Context, email, role string) error {
	if err := m.ensureReady(); err != nil {
		return err
	}
	if m.users == nil {
		return errors.New("perm: UserDirectory is not configured")
	}
	user, err := m.users.FindUserByEmail(ctx, email)
	if err != nil {
		return err
	}
	return m.AssignRole(ctx, user.ID, role)
}

// UnassignRole removes a role from a user ID.
func (m *Module) UnassignRole(_ context.Context, userID, role string) error {
	if err := m.ensureReady(); err != nil {
		return err
	}
	uid := strings.TrimSpace(userID)
	r := normalizeName(role)
	if uid == "" || r == "" {
		return ErrInvalidInput
	}
	_, err := m.enforcer.RemoveGroupingPolicy(uid, r)
	return err
}

// UserRoles returns the roles directly assigned to userID.
func (m *Module) UserRoles(_ context.Context, userID string) ([]string, error) {
	if err := m.ensureReady(); err != nil {
		return nil, err
	}
	return m.enforcer.GetRolesForUser(strings.TrimSpace(userID))
}

// RoleUsers returns the subjects/user IDs assigned to role.
func (m *Module) RoleUsers(ctx context.Context, role string) ([]string, error) {
	if err := m.ensureReady(); err != nil {
		return nil, err
	}
	members, err := m.enforcer.GetUsersForRole(normalizeName(role))
	if err != nil {
		return nil, err
	}
	records, err := m.store.ListRoleRecords(ctx)
	if err != nil {
		return nil, err
	}
	isRole := make(map[string]bool, len(records))
	for _, r := range records {
		isRole[r.Name] = true
	}
	users := members[:0]
	for _, id := range members {
		if !isRole[id] {
			users = append(users, id)
		}
	}
	return users, nil
}

// RolePermissions returns direct permissions granted to a role.
func (m *Module) RolePermissions(_ context.Context, role string) ([]Permission, error) {
	if err := m.ensureReady(); err != nil {
		return nil, err
	}
	policies, err := m.enforcer.GetPermissionsForUser(normalizeName(role))
	if err != nil {
		return nil, err
	}
	return policiesToPermissions(policies), nil
}

// UserPermissions returns all effective permissions for a user (including via roles).
func (m *Module) UserPermissions(_ context.Context, userID string) ([]Permission, error) {
	if err := m.ensureReady(); err != nil {
		return nil, err
	}
	policies, err := m.enforcer.GetImplicitPermissionsForUser(strings.TrimSpace(userID))
	if err != nil {
		return nil, err
	}
	return policiesToPermissions(policies), nil
}

// UsersWithRoles lists users from auth-api's users table along with their roles and permissions.
func (m *Module) UsersWithRoles(ctx context.Context) ([]UserSummary, error) {
	if err := m.ensureReady(); err != nil {
		return nil, err
	}
	if m.users == nil {
		return nil, errors.New("perm: UserDirectory is not configured")
	}
	users, err := m.users.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	summaries := make([]UserSummary, 0, len(users))
	for _, u := range users {
		roles, err := m.UserRoles(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		perms, err := m.UserPermissions(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		summaries = append(summaries, UserSummary{
			User:        u,
			Roles:       roles,
			Permissions: perms,
		})
	}
	return summaries, nil
}

// Enforce checks whether subject is allowed to perform act on obj.
func (m *Module) Enforce(subject, obj, act string) (bool, error) {
	if err := m.ensureReady(); err != nil {
		return false, err
	}
	return m.enforcer.Enforce(strings.TrimSpace(subject), strings.TrimSpace(obj), checkAction(act))
}

// Can checks whether subject has permission (obj, act), returning false on errors.
func (m *Module) Can(subject, obj, act string) bool {
	allowed, err := m.Enforce(subject, obj, act)
	return err == nil && allowed
}

// Deprecated: use Can(sub, obj, ActView).
func (m *Module) CanRead(subject, obj string) bool { return m.Can(subject, obj, ActView) }

// Deprecated: use Can(sub, obj, ActEdit).
func (m *Module) CanWrite(subject, obj string) bool { return m.Can(subject, obj, ActEdit) }

// CanOwn:
//
//	perms.CanOwn(user.ID, post.AuthorID, "posts", authperm.ActEdit)
func (m *Module) CanOwn(userID, ownerID, obj, act string) bool {
	uid := strings.TrimSpace(userID)
	if uid != "" && m.allowed(uid, true, obj, act) {
		return true
	}
	return uid != "" && uid == strings.TrimSpace(ownerID) && m.Can(m.config.OwnerRole, obj, act)
}

func (m *Module) ensureReady() error {
	if m.enforcer == nil || m.store == nil {
		return errors.New("perm: call Init before using Module")
	}
	return nil
}

func (m *Module) ensureRoleRecord(ctx context.Context, role string) error {
	records, err := m.store.ListRoleRecords(ctx)
	if err != nil {
		return err
	}
	for _, rec := range records {
		if rec.Name == role {
			return nil
		}
	}
	return m.store.UpsertRole(ctx, role, "")
}

func normalizeName(s string) string {
	return strings.TrimSpace(s)
}

func policiesToPermissions(policies [][]string) []Permission {
	perms := make([]Permission, 0, len(policies))
	for _, p := range policies {
		if len(p) < 3 {
			continue
		}
		perms = append(perms, Permission{Object: p[1], Action: p[2]})
	}
	return perms
}

func (m *Module) migrateActions() error {
	policies, err := m.enforcer.GetPolicy()
	if err != nil {
		return err
	}
	for _, p := range policies {
		if len(p) < 3 || (p[2] != "read" && p[2] != "write") {
			continue
		}
		for _, a := range expandAction(p[2]) {
			if _, err := m.enforcer.AddPolicy(p[0], p[1], a); err != nil {
				return err
			}
		}
		if _, err := m.enforcer.RemovePolicy(p[0], p[1], p[2]); err != nil {
			return err
		}
	}
	return nil
}
