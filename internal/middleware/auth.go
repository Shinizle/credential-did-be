package middleware

import (
	"context"
	"net/http"
	"strings"

	"github.com/issuer-credential-app/backend/internal/response"
	"github.com/issuer-credential-app/backend/pkg/jwtutil"
)

// contextKey is an unexported type for context keys in this package.
type contextKey string

// ClaimsContextKey is the key used to store JWT claims in the request context.
const ClaimsContextKey contextKey = "claims"

// Auth returns a middleware that validates a Bearer JWT token from the
// Authorization header and stores the parsed claims in the request context.
func Auth(jwtSecret string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				response.Error(w, http.StatusUnauthorized, "missing authorization header")
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") {
				response.Error(w, http.StatusUnauthorized, "invalid authorization header format")
				return
			}

			claims, err := jwtutil.ParseToken(parts[1], jwtSecret)
			if err != nil {
				response.Error(w, http.StatusUnauthorized, "invalid or expired token")
				return
			}

			ctx := context.WithValue(r.Context(), ClaimsContextKey, claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// ClaimsFromContext retrieves the JWT claims stored in the request context.
func ClaimsFromContext(ctx context.Context) (*jwtutil.Claims, bool) {
	claims, ok := ctx.Value(ClaimsContextKey).(*jwtutil.Claims)
	return claims, ok
}
