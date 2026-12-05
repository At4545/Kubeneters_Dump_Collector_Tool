package handlers

import (
  "encoding/json"
  "net/http"

  "github.com/go-chi/chi/v5"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/k8s"
  "github.com/openshift-tcpdump/openshift-tcpdump/internal/middleware"
)

// ListNamespacesHandler returns namespaces accessible by the authenticated user's token.
func ListNamespacesHandler(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("Content-Type", "application/json")

  authCtx := middleware.GetAuthContext(r.Context())
  if authCtx == nil {
    w.WriteHeader(http.StatusInternalServerError)
    json.NewEncoder(w).Encode(map[string]string{"error": "missing auth context"})
    return
  }

  namespaces, err := k8s.ListNamespaces(authCtx.ClusterURL, authCtx.Token)
  if err != nil {
    w.WriteHeader(http.StatusBadGateway)
    json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
    return
  }

  if namespaces == nil {
    namespaces = []k8s.NamespaceInfo{}
  }

  w.WriteHeader(http.StatusOK)
  json.NewEncoder(w).Encode(namespaces)
}

// ListDeploymentsHandler returns deployments in the specified namespace.
func ListDeploymentsHandler(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("Content-Type", "application/json")

  authCtx := middleware.GetAuthContext(r.Context())
  if authCtx == nil {
    w.WriteHeader(http.StatusInternalServerError)
    json.NewEncoder(w).Encode(map[string]string{"error": "missing auth context"})
    return
  }

  namespace := chi.URLParam(r, "namespace")
  if namespace == "" {
    w.WriteHeader(http.StatusBadRequest)
    json.NewEncoder(w).Encode(map[string]string{"error": "namespace parameter required"})
    return
  }

  deployments, err := k8s.ListDeployments(authCtx.ClusterURL, authCtx.Token, namespace)
  if err != nil {
    w.WriteHeader(http.StatusBadGateway)
    json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
    return
  }

  if deployments == nil {
    deployments = []k8s.DeploymentInfo{}
  }

  w.WriteHeader(http.StatusOK)
  json.NewEncoder(w).Encode(deployments)
}

// ListPodsHandler returns pods for the specified deployment.
func ListPodsHandler(w http.ResponseWriter, r *http.Request) {
  w.Header().Set("Content-Type", "application/json")

  authCtx := middleware.GetAuthContext(r.Context())
  if authCtx == nil {
    w.WriteHeader(http.StatusInternalServerError)
    json.NewEncoder(w).Encode(map[string]string{"error": "missing auth context"})
    return
  }

  namespace := chi.URLParam(r, "namespace")
  deployment := chi.URLParam(r, "deployment")
  if namespace == "" || deployment == "" {
    w.WriteHeader(http.StatusBadRequest)
    json.NewEncoder(w).Encode(map[string]string{"error": "namespace and deployment parameters required"})
    return
  }

  pods, err := k8s.ListPodsForDeployment(authCtx.ClusterURL, authCtx.Token, namespace, deployment)
  if err != nil {
    w.WriteHeader(http.StatusBadGateway)
    json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
    return
  }

  if pods == nil {
    pods = []k8s.PodInfo{}
  }

  w.WriteHeader(http.StatusOK)
  json.NewEncoder(w).Encode(pods)
}


