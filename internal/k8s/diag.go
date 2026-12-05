package k8s

import (
  "encoding/json"
  "fmt"
  "io"
  "net/http"
  "net/url"
  "strings"
)

// ContainerState is a container of a pod and whether it is currently running.
type ContainerState struct {
  Name    string `json:"name"`
  Running bool   `json:"running"`
}

// GetPodContainers returns the pod phase and its containers (spec order) using the USER's token.
func GetPodContainers(clusterURL, token, namespace, pod string) (string, []ContainerState, error) {
  client := newInsecureClient()
  reqURL := strings.TrimRight(clusterURL, "/") +
    "/api/v1/namespaces/" + url.PathEscape(namespace) + "/pods/" + url.PathEscape(pod)
  req, err := http.NewRequest(http.MethodGet, reqURL, nil)
  if err != nil {
    return "", nil, fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return "", nil, fmt.Errorf("requesting pod: %w", err)
  }
  defer resp.Body.Close()
  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return "", nil, fmt.Errorf("reading pod response: %w", err)
  }
  if resp.StatusCode != http.StatusOK {
    msg := string(body)
    if len(msg) > 200 {
      msg = msg[:200] + "..."
    }
    return "", nil, fmt.Errorf("K8s API status %d: %s", resp.StatusCode, msg)
  }

  var p struct {
    Spec struct {
      Containers []struct {
        Name string `json:"name"`
      } `json:"containers"`
    } `json:"spec"`
    Status struct {
      Phase             string `json:"phase"`
      ContainerStatuses []struct {
        Name  string `json:"name"`
        State struct {
          Running *struct{} `json:"running"`
        } `json:"state"`
      } `json:"containerStatuses"`
    } `json:"status"`
  }
  if err := json.Unmarshal(body, &p); err != nil {
    return "", nil, fmt.Errorf("parsing pod response: %w", err)
  }

  running := map[string]bool{}
  for _, cs := range p.Status.ContainerStatuses {
    running[cs.Name] = cs.State.Running != nil
  }
  out := make([]ContainerState, 0, len(p.Spec.Containers))
  for _, c := range p.Spec.Containers {
    out = append(out, ContainerState{Name: c.Name, Running: running[c.Name]})
  }
  return p.Status.Phase, out, nil
}

// CheckExecPermission asks the API server (SelfSubjectAccessReview, user's token) whether the
// user may `create` the `pods/exec` subresource in the namespace.
func CheckExecPermission(clusterURL, token, namespace string) (bool, error) {
  client := newInsecureClient()
  payload, err := json.Marshal(map[string]interface{}{
    "apiVersion": "authorization.k8s.io/v1",
    "kind":       "SelfSubjectAccessReview",
    "spec": map[string]interface{}{
      "resourceAttributes": map[string]string{
        "namespace":   namespace,
        "verb":        "create",
        "resource":    "pods",
        "subresource": "exec",
      },
    },
  })
  if err != nil {
    return false, err
  }
  reqURL := strings.TrimRight(clusterURL, "/") + "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
  req, err := http.NewRequest(http.MethodPost, reqURL, strings.NewReader(string(payload)))
  if err != nil {
    return false, fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)
  req.Header.Set("Content-Type", "application/json")

  resp, err := client.Do(req)
  if err != nil {
    return false, fmt.Errorf("requesting access review: %w", err)
  }
  defer resp.Body.Close()
  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return false, fmt.Errorf("reading access review: %w", err)
  }
  if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
    return false, fmt.Errorf("access review returned status %d", resp.StatusCode)
  }
  var r struct {
    Status struct {
      Allowed bool `json:"allowed"`
    } `json:"status"`
  }
  if err := json.Unmarshal(body, &r); err != nil {
    return false, fmt.Errorf("parsing access review: %w", err)
  }
  return r.Status.Allowed, nil
}


