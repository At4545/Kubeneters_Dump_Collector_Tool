package middleware

import (
  "context"
  "encoding/json"
  "net/http"
  "strings"
)

// contextKey is an unexported type for context keys in this package.
type contextKey string

const authContextKey contextKey = "authContext"

// AuthContext holds the authenticated user's token and resolved cluster information.
type AuthContext struct {
  Token       string
  ClusterURL  string
  ClusterName string
}

// AuthMiddleware returns a Chi-compatible middleware that extracts and validates
// the Authorization bearer token and X-Cluster header from each request.
// The clusterResolver maps a cluster name to its API URL.
func AuthMiddleware(clusterResolver func(string) (string, bool)) func(http.Handler) http.Handler {
  return func(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
      w.Header().Set("Content-Type", "application/json")

      // Extract bearer token
      authHeader := r.Header.Get("Authorization")
      if !strings.HasPrefix(authHeader, "Bearer ") {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]string{"error": "missing authorization token"})
        return
      }
      token := strings.TrimPrefix(authHeader, "Bearer ")

      // Extract cluster name
      clusterName := r.Header.Get("X-Cluster")
      if clusterName == "" {
        w.WriteHeader(http.StatusUnauthorized)
        json.NewEncoder(w).Encode(map[string]string{"error": "missing X-Cluster header"})
        return
      }

      // Resolve cluster name to API URL
      clusterURL, ok := clusterResolver(clusterName)
      if !ok {
        w.WriteHeader(http.StatusBadRequest)
        json.NewEncoder(w).Encode(map[string]string{"error": "unknown cluster"})
        return
      }

      // Store auth context and continue
      authCtx := &AuthContext{
        Token:       token,
        ClusterURL:  clusterURL,
        ClusterName: clusterName,
      }
      ctx := context.WithValue(r.Context(), authContextKey, authCtx)
      next.ServeHTTP(w, r.WithContext(ctx))
    })
  }
}

// GetAuthContext extracts the AuthContext from the request context.
// Returns nil if no AuthContext is present.
func GetAuthContext(ctx context.Context) *AuthContext {
  ac, _ := ctx.Value(authContextKey).(*AuthContext)
  return ac
}
 
