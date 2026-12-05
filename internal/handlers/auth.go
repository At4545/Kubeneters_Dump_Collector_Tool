package handlers

import (
  "encoding/json"
  "net/http"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/k8s"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/middleware"
)

// ValidateResponse is the JSON response for the token validation endpoint.
type ValidateResponse struct {
  Valid       bool   `json:"valid"`
  Username    string `json:"username,omitempty"`
  Error       string `json:"error,omitempty"`
  RBACWarning string `json:"rbac_warning,omitempty"`
}

// ValidateTokenHandler validates the bearer token against the resolved cluster
// and returns the user's identity along with any RBAC warnings.
func ValidateTokenHandler(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("Content-Type", "application/json")

  authCtx := middleware.GetAuthContext(r.Context())
  if authCtx == nil {
    w.WriteHeader(http.StatusInternalServerError)
    json.NewEncoder(w).Encode(ValidateResponse{Valid: false, Error: "missing auth context"})
    return
  }

  // Validate the token against the cluster
  userInfo, err := k8s.ValidateToken(authCtx.ClusterURL, authCtx.Token)
  if err != nil {
    w.WriteHeader(http.StatusUnauthorized)
    json.NewEncoder(w).Encode(ValidateResponse{Valid: false, Error: "Invalid or expired token"})
    return
  }

  // Check RBAC - failure does NOT fail the endpoint
  resp := ValidateResponse{
    Valid:    true,
    Username: userInfo.Username,
  }

  rbacResult, err := k8s.CheckRBAC(authCtx.ClusterURL, authCtx.Token)
  if err != nil {
    resp.RBACWarning = "Unable to check permissions"
  } else if rbacResult.Warning != "" {
    resp.RBACWarning = rbacResult.Warning
  }

  w.WriteHeader(http.StatusOK)
  json.NewEncoder(w).Encode(resp)
}


