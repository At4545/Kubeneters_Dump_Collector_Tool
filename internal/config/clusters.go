package config

import (
  "encoding/json"
  "fmt"
  "os"
)

// DefaultClustersPath is the default location for the clusters configuration file.
const DefaultClustersPath = "/etc/config/clusters/clusters.json"

// ClusterEntry represents a single cluster in the configuration.
type ClusterEntry struct {
  Name   string `json:"name"`
  APIURL string `json:"api_url"`
}

// ClusterResolver maps a cluster name to its API URL.
type ClusterResolver = func(name string) (apiURL string, ok bool)

// LoadClusters reads and parses the clusters configuration file.
func LoadClusters(path string) ([]ClusterEntry, error) {
  data, err := os.ReadFile(path)
  if err != nil {
    return nil, fmt.Errorf("reading clusters config %s: %w", path, err)
  }

  var clusters []ClusterEntry
  if err := json.Unmarshal(data, &clusters); err != nil {
    return nil, fmt.Errorf("parsing clusters config: %w", err)
  }
  return clusters, nil
}

// NewClusterResolver creates a resolver function from the clusters config file.
// The returned closure maps cluster names to their API URLs.
func NewClusterResolver(path string) (ClusterResolver, error) {
  clusters, err := LoadClusters(path)
  if err != nil {
    return nil, err
  }

  m := make(map[string]string, len(clusters))
  for _, c := range clusters {
    m[c.Name] = c.APIURL
  }

  return func(name string) (string, bool) {
    url, ok := m[name]
    return url, ok
  }, nil
}

// ClusterNames returns the ordered list of cluster names from the config file.
func ClusterNames(path string) ([]string, error) {
  clusters, err := LoadClusters(path)
  if err != nil {
    return nil, err
  }

  names := make([]string, len(clusters))
  for i, c := range clusters {
    names[i] = c.Name
  }
  return names, nil
}


