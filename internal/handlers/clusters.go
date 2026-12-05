package handlers

import (
  "encoding/json"
  "net/http"

  "github.com/openshift-tcpdump/openshift-tcpdump/internal/config"
)

// NewListClustersHandler returns an http.HandlerFunc that serves the list of
// available cluster names as a JSON array. The clusters config is read fresh
// on each request so that ConfigMap updates are picked up without a restart.
func NewListClustersHandler(clustersPath string) http.HandlerFunc {
  return func(w http.ResponseWriter, r *http.Request) {
    names, err := config.ClusterNames(clustersPath)
    if err != nil {
      w.Header().Set("Content-Type", "application/json")
      w.WriteHeader(http.StatusInternalServerError)
      json.NewEncoder(w).Encode(map[string]string{"error": "unable to load cluster list"})
      return
    }

    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(http.StatusOK)
    json.NewEncoder(w).Encode(names)
  }
}


