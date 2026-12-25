package authperm_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	authapi "github.com/SORNISITH/auth-api"
	"github.com/SORNISITH/auth-api/database/sqlstore"
	"github.com/SORNISITH/auth-perm"
	"github.com/gin-gonic/gin"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func TestPersistenceAcrossRestartAndRBAC(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "perm.db")

	p1 := authperm.New(authperm.Config{
		Dialect: authperm.SQLite,
		DSN:     dbPath,
	})
	if err := p1.InitContext(ctx); err != nil {
		t.Fatalf("p1 Init: %v", err)
	}

	if err := p1.AddRole(ctx, "viewer", "Read-only access"); err != nil {
		t.Fatalf("AddRole viewer: %v", err)
	}
	if err := p1.AddRole(ctx, "editor", "Read and write articles"); err != nil {
		t.Fatalf("AddRole editor: %v", err)
	}
	if err := p1.Grant(ctx, "viewer", "articles", "read"); err != nil {
		t.Fatalf("Grant viewer: %v", err)
	}
	if err := p1.Grant(ctx, "editor", "articles", "write"); err != nil {
		t.Fatalf("Grant editor: %v", err)
	}
	// Role hierarchy: editor inherits viewer.
	if _, err := p1.Enforcer().AddGroupingPolicy("editor", "viewer"); err != nil {
		t.Fatalf("AddGroupingPolicy hierarchy: %v", err)
	}
	if err := p1.AssignRole(ctx, "user-1", "editor"); err != nil {
		t.Fatalf("AssignRole: %v", err)
	}
	if err := p1.Close(); err != nil {
		t.Fatalf("p1 Close: %v", err)
	}

	// Reopen a brand new Engine against the same SQLite database.
	p2 := authperm.New(authperm.Config{
		Dialect: authperm.SQLite,
		DSN:     dbPath,
	})
	if err := p2.InitContext(ctx); err != nil {
		t.Fatalf("p2 Init: %v", err)
	}
	defer func() { _ = p2.Close() }()

	if !p2.Can("user-1", "articles", authperm.ActView) {
		t.Fatal("expected user-1 to inherit articles read permission after reload")
	}
	if !p2.Can("user-1", "articles", authperm.ActEdit) {
		t.Fatal("expected user-1 to have articles write permission after reload")
	}
	if p2.Can("user-1", "articles", "delete") {
		t.Fatal("did not expect user-1 to have articles delete permission")
	}

	roles, err := p2.ListRoles(ctx)
	if err != nil {
		t.Fatalf("ListRoles: %v", err)
	}
	if len(roles) != 2 {
		t.Fatalf("ListRoles count = %d, want 2 (%+v)", len(roles), roles)
	}

	if err := p2.Revoke(ctx, "editor", "articles", "write"); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if p2.Can("user-1", "articles", authperm.ActEdit) {
		t.Fatal("expected write permission to be revoked")
	}

	if err := p2.UnassignRole(ctx, "user-1", "editor"); err != nil {
		t.Fatalf("UnassignRole: %v", err)
	}
	if p2.Can("user-1", "articles", authperm.ActView) {
		t.Fatal("expected read permission to be gone after UnassignRole")
	}
}

func TestAuthAPIIntegrationAndProtectedRoutes(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "app.db")

	// Shared SQL store created by auth-api (owns auth_users table).
	store := sqlstore.New(sqlstore.Config{
		Dialect: sqlstore.SQLite,
		DSN:     dbPath,
	})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("sqlstore Init: %v", err)
	}
	defer func() { _ = store.Close() }()

	router := gin.New()
	sessionKey, err := authapi.NewSessionKey()
	if err != nil {
		t.Fatalf("NewSessionKey: %v", err)
	}
	authMod := authapi.New(authapi.Config{
		Router:        router,
		Database:      store,
		Prefix:        "/auth",
		SessionKey:    sessionKey,
		SessionMode:   authapi.SessionJWT,
		PublicBaseURL: "http://127.0.0.1:7273",
	})
	if err := authMod.Init(); err != nil {
		t.Fatalf("auth Init: %v", err)
	}

	// Perm shares the same *sql.DB, communicates with authMod & auth_users.
	permMod := authperm.New(authperm.Config{
		Router:      router,
		Auth:        authMod,
		DB:          store.DB,
		Dialect:     authperm.Dialect(store.Dialect),
		VerifyUsers: true,
	})
	if err := permMod.InitContext(ctx); err != nil {
		t.Fatalf("perm Init: %v", err)
	}

	// Define roles and permissions.
	_ = permMod.AddRole(ctx, "admin", "Full access")
	_ = permMod.Grant(ctx, "admin", "*", "*")
	_ = permMod.AddRole(ctx, "reader", "Can read articles")
	_ = permMod.Grant(ctx, "reader", "articles", "read")
	_ = permMod.Grant(ctx, "reader", "/api/docs/:id", "read")

	// Protected routes demonstrating permission-based guards.
	router.GET("/api/articles", permMod.RequireAccess("articles"), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"ok": true, "op": "read"})
	})
	router.POST("/api/articles", permMod.RequireAccess("articles"), func(c *gin.Context) {
		c.JSON(http.StatusCreated, gin.H{"ok": true, "op": "write"})
	})
	router.GET("/api/docs/:id", permMod.RequireRoute(), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"doc": c.Param("id")})
	})
	router.GET("/api/admin-only", permMod.RequireRole("admin"), func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"admin": true})
	})

	// Missing user check when VerifyUsers is true.
	if err := permMod.AssignRole(ctx, "non-existent-id", "reader"); !errors.Is(err, authperm.ErrUserNotFound) {
		t.Fatalf("AssignRole unknown user err = %v, want ErrUserNotFound", err)
	}

	// Register two users via auth-api HTTP endpoint so we get real JWT tokens.
	aliceToken := registerUserAndGetCookie(t, router, "alice@example.com", "alice", "StrongPass123!")
	bobToken := registerUserAndGetCookie(t, router, "bob@example.com", "bob", "StrongPass123!")

	if err := permMod.AssignRoleByEmail(ctx, "alice@example.com", "reader"); err != nil {
		t.Fatalf("AssignRoleByEmail alice: %v", err)
	}
	if err := permMod.AssignRoleByEmail(ctx, "bob@example.com", "admin"); err != nil {
		t.Fatalf("AssignRoleByEmail bob: %v", err)
	}

	// Unauthenticated request -> 401.
	assertStatus(t, router, http.MethodGet, "/api/articles", "", "", http.StatusUnauthorized)

	// Alice (reader): allowed to read articles and /api/docs/:id, forbidden to write articles or access admin-only.
	assertStatus(t, router, http.MethodGet, "/api/articles", aliceToken, "", http.StatusOK)
	assertStatus(t, router, http.MethodGet, "/api/docs/42", aliceToken, "", http.StatusOK)
	assertStatus(t, router, http.MethodPost, "/api/articles", aliceToken, "", http.StatusForbidden)
	assertStatus(t, router, http.MethodGet, "/api/admin-only", aliceToken, "", http.StatusForbidden)

	// Bob (admin): allowed everywhere.
	assertStatus(t, router, http.MethodPost, "/api/articles", bobToken, "", http.StatusCreated)
	assertStatus(t, router, http.MethodGet, "/api/admin-only", bobToken, "", http.StatusOK)

	// Check /api/perm/me for Alice.
	meBody := assertStatus(t, router, http.MethodGet, "/api/perm/me", aliceToken, "", http.StatusOK)
	if !strings.Contains(meBody, "alice@example.com") || !strings.Contains(meBody, "reader") {
		t.Fatalf("/api/perm/me unexpected body: %s", meBody)
	}

	// Check /api/perm/users (requires perm read): forbidden for Alice, allowed for Bob.
	assertStatus(t, router, http.MethodGet, "/api/perm/users", aliceToken, "", http.StatusForbidden)
	usersBody := assertStatus(t, router, http.MethodGet, "/api/perm/users", bobToken, "", http.StatusOK)
	if !strings.Contains(usersBody, "alice@example.com") || !strings.Contains(usersBody, "bob@example.com") {
		t.Fatalf("/api/perm/users missing auth_users entries: %s", usersBody)
	}

	// Bob promotes Alice via HTTP API /api/perm/users/:id/roles.
	alice, err := store.FindUserByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("FindUserByEmail alice: %v", err)
	}
	assertStatus(t, router, http.MethodPost, "/api/perm/roles", bobToken, `{"name":"writer","description":"Write articles","permissions":[{"object":"articles","action":"write"}]}`, http.StatusCreated)
	assertStatus(t, router, http.MethodPost, "/api/perm/users/"+alice.ID+"/roles", bobToken, `{"role":"writer"}`, http.StatusOK)

	// Now Alice can write articles!
	assertStatus(t, router, http.MethodPost, "/api/articles", aliceToken, "", http.StatusCreated)
}

func TestSQLUserDirectoryReadsAuthUsersTable(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "shared.db")

	store := sqlstore.New(sqlstore.Config{Dialect: sqlstore.SQLite, DSN: dbPath})
	if err := store.Init(ctx); err != nil {
		t.Fatalf("sqlstore Init: %v", err)
	}
	defer func() { _ = store.Close() }()

	u, err := store.CreateUser(ctx, "carol@example.com", "carol", []byte("hash"))
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Initialize auth-perm with just DB + Dialect (automatically reads auth_users table).
	permMod := authperm.New(authperm.Config{
		DB:          store.DB,
		Dialect:     authperm.SQLite,
		VerifyUsers: true,
	})
	if err := permMod.InitContext(ctx); err != nil {
		t.Fatalf("perm Init: %v", err)
	}
	if err := permMod.AssignRoleByEmail(ctx, "carol@example.com", "member"); err != nil {
		t.Fatalf("AssignRoleByEmail: %v", err)
	}
	summaries, err := permMod.UsersWithRoles(ctx)
	if err != nil {
		t.Fatalf("UsersWithRoles: %v", err)
	}
	if len(summaries) != 1 || summaries[0].ID != u.ID || len(summaries[0].Roles) != 1 || summaries[0].Roles[0] != "member" {
		t.Fatalf("unexpected UsersWithRoles: %+v", summaries)
	}
}

func registerUserAndGetCookie(t *testing.T, router *gin.Engine, email, username, password string) string {
	t.Helper()
	form := "email=" + email + "&username=" + username + "&password=" + password
	req := httptest.NewRequest(http.MethodPost, "/auth/api/register", strings.NewReader(form))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusSeeOther && rec.Code != http.StatusOK {
		t.Fatalf("register %s failed: status=%d body=%s", email, rec.Code, rec.Body.String())
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "auth_session" {
			return c.Value
		}
	}
	t.Fatalf("missing auth_session cookie for %s", email)
	return ""
}

func assertStatus(t *testing.T, router *gin.Engine, method, path, cookieToken, jsonBody string, want int) string {
	t.Helper()
	var bodyReader *bytes.Reader
	if jsonBody != "" {
		bodyReader = bytes.NewReader([]byte(jsonBody))
	} else {
		bodyReader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, bodyReader)
	req.Header.Set("Accept", "application/json")
	if jsonBody != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookieToken != "" {
		req.Header.Set("Authorization", "Bearer "+cookieToken)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s %s status = %d, want %d (body: %s)", method, path, rec.Code, want, rec.Body.String())
	}
	if rec.Header().Get("Content-Type") != "" && strings.Contains(rec.Header().Get("Content-Type"), "application/json") {
		var js any
		if err := json.Unmarshal(rec.Body.Bytes(), &js); err != nil {
			t.Fatalf("%s %s invalid JSON response: %v", method, path, err)
		}
	}
	return rec.Body.String()
}
