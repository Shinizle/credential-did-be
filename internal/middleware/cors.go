package middleware

import (
	"net/http"
	"strings"
)

// CORSOptions configures the CORS middleware behaviour.
type CORSOptions struct {
	// AllowedOrigins is a list of origins that are allowed.
	// Use ["*"] to allow all origins (development only).
	AllowedOrigins []string

	// AllowedMethods defaults to common REST methods if empty.
	AllowedMethods []string

	// AllowedHeaders defaults to common headers if empty.
	AllowedHeaders []string

	// AllowCredentials sets the Access-Control-Allow-Credentials header.
	AllowCredentials bool

	// MaxAge sets the preflight cache duration in seconds (default 86400).
	MaxAge string
}

// CORS returns a middleware that handles Cross-Origin Resource Sharing.
// It responds to OPTIONS preflight requests and sets the appropriate headers
// on all other requests.
func CORS(opts CORSOptions) func(http.Handler) http.Handler {
	if len(opts.AllowedMethods) == 0 {
		opts.AllowedMethods = []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
	}
	if len(opts.AllowedHeaders) == 0 {
		opts.AllowedHeaders = []string{
			"Accept",
			"Authorization",
			"Content-Type",
			"X-Request-ID",
		}
	}
	if opts.MaxAge == "" {
		opts.MaxAge = "86400"
	}

	allowedMethods := strings.Join(opts.AllowedMethods, ", ")
	allowedHeaders := strings.Join(opts.AllowedHeaders, ", ")

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")

			// Determine if the origin is allowed
			allowed := isOriginAllowed(origin, opts.AllowedOrigins)

			if allowed && origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
			} else if len(opts.AllowedOrigins) == 1 && opts.AllowedOrigins[0] == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			}

			w.Header().Set("Access-Control-Allow-Methods", allowedMethods)
			w.Header().Set("Access-Control-Allow-Headers", allowedHeaders)
			w.Header().Set("Access-Control-Max-Age", opts.MaxAge)
			w.Header().Set("Vary", "Origin")

			if opts.AllowCredentials {
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}

			// Handle preflight request — respond immediately with 204
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

// isOriginAllowed checks whether the given origin is in the allowed list.
// A wildcard "*" in the list allows all origins.
func isOriginAllowed(origin string, allowed []string) bool {
	for _, a := range allowed {
		if a == "*" || strings.EqualFold(a, origin) {
			return true
		}
	}
	return false
}
