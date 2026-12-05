package handlers

import (
"encoding/json"
"net/http"
)

type healthResponse struct {
Status string `json:"status"`
}

func HealthzHandler(w http.ResponseWriter, r *http.Request) {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusOK)
json.NewEncoder(w).Encode(healthResponse{Status: "ok"})
}

func ReadyzHandler(w http.ResponseWriter, r *http.Request) {
w.Header().Set("Content-Type", "application/json")
w.WriteHeader(http.StatusOK)
json.NewEncoder(w).Encode(healthResponse{Status: "ready"})
}


