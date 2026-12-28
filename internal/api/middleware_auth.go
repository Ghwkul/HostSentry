package api

import (
	"context"
	"crypto/subtle"
	"net/http"
	"strings"

	"github.com/patchguard/patchguard/internal/auth"
	"github.com/patchguard/patchguard/internal/models"
)

type ctxKey string

const userCtxKey ctxKey = "auth_user"
const SessionCookieName = "pg_session"

func currentUser(r *http.Request) *models.User {
	if u, ok := r.Context().Value(userCtxKey).(*models.User); ok {
		return u
	}
	return nil
}

func currentUsername(r *http.Request) string {
	if u := currentUser(r); u != nil {
		return u.Username
	}
	return "console"
}

func extractSessionToken(r *http.Request) string {
	if c, err := r.Cookie(SessionCookieName); err == nil && c.Value != "" {
		return strings.TrimSpace(c.Value)
	}
	if ah := r.Header.Get("Authorization"); strings.HasPrefix(strings.ToLower(ah), "bearer ") {
		return strings.TrimSpace(ah[7:])
	}
	if tok := r.Header.Get("X-Admin-Token"); tok != "" {
		return strings.TrimSpace(tok)
	}
	return ""
}

// requireAuth enforces session cookie / bearer authentication (or emergency ADMIN_TOKEN / AUTH_DISABLED bypass).
func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.AuthDisabled {
			admin := &models.User{
				ID:          "dev-bypass-admin",
				Username:    "dev-admin",
				FullName:    "Open Testing Mode (RBAC Paused)",
				Role:        "admin",
				Status:      "active",
				Permissions: auth.PermissionsForRole("admin"),
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userCtxKey, admin)))
			return
		}

		tok := extractSessionToken(r)
		if tok == "" {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}

		// Backward-compatible emergency ADMIN_TOKEN bypass only if explicitly configured.
		if s.cfg.AdminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.cfg.AdminToken)) == 1 {
			admin := &models.User{
				ID:          "env-admin",
				Username:    "admin-token",
				Role:        "admin",
				Status:      "active",
				Permissions: auth.PermissionsForRole("admin"),
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userCtxKey, admin)))
			return
		}

		user, err := s.store.GetUserBySessionHash(r.Context(), auth.HashToken(tok))
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid or expired session")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userCtxKey, &user)))
	})
}

// requirePerm verifies the authenticated user holds perm (must follow requireAuth).
func (s *Server) requirePerm(perm string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := currentUser(r)
			if u == nil {
				writeError(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if !auth.HasPermission(u.Role, perm) {
				writeError(w, http.StatusForbidden, "insufficient permissions: requires "+perm)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
