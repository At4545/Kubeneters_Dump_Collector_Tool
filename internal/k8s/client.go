package k8s

import (
  "crypto/tls"
  "encoding/json"
  "fmt"
  "io"
  "net/http"
  "net/url"
  "strings"
  "time"
)

// UserInfo holds the authenticated user's identity from OpenShift.
type UserInfo struct {
  Username string
  Groups   []string
}

// RBACResult holds the outcome of a permissions check.
type RBACResult struct {
  Allowed bool
  Warning string
}

// NamespaceInfo holds metadata about a Kubernetes namespace.
type NamespaceInfo struct {
  Name   string `json:"name"`
  Status string `json:"status"`
}

// DeploymentInfo holds metadata about a Kubernetes deployment.
type DeploymentInfo struct {
  Name          string `json:"name"`
  Namespace     string `json:"namespace"`
  Replicas      int32  `json:"replicas"`
  ReadyReplicas int32  `json:"ready_replicas"`
}

// PodInfo holds metadata about a Kubernetes pod.
type PodInfo struct {
  Name       string `json:"name"`
  Namespace  string `json:"namespace"`
  NodeName   string `json:"node_name"`
  PodIP      string `json:"pod_ip"`
  Status     string `json:"status"`
  Selectable bool   `json:"selectable"`
}

// usersResponse is a minimal struct for parsing the OpenShift users/~ response.
type usersResponse struct {
  Metadata struct {
    Name string `json:"name"`
  } `json:"metadata"`
  Groups []string `json:"groups"`
}

// selfSubjectAccessReviewResponse is a minimal struct for parsing the SSAR response.
type selfSubjectAccessReviewResponse struct {
  Status struct {
    Allowed bool `json:"allowed"`
  } `json:"status"`
}

// newInsecureClient returns an http.Client that skips TLS verification with a 10s timeout.
func newInsecureClient() *http.Client {
  return &http.Client{
    Timeout: 10 * time.Second,
    Transport: &http.Transport{
      TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // OpenShift internal clusters use self-signed certs
    },
  }
}

// ValidateToken validates an OpenShift token against the cluster's user API.
// Returns the authenticated user's info on success.
func ValidateToken(clusterURL, token string) (*UserInfo, error) {
  client := newInsecureClient()

  url := strings.TrimRight(clusterURL, "/") + "/apis/user.openshift.io/v1/users/~"
  req, err := http.NewRequest(http.MethodGet, url, nil)
  if err != nil {
    return nil, fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return nil, fmt.Errorf("requesting user info: %w", err)
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return nil, fmt.Errorf("reading response body: %w", err)
  }

  switch resp.StatusCode {
  case http.StatusOK:
    var u usersResponse
    if err := json.Unmarshal(body, &u); err != nil {
      return nil, fmt.Errorf("parsing user response: %w", err)
    }
    return &UserInfo{
      Username: u.Metadata.Name,
      Groups:   u.Groups,
    }, nil
  case http.StatusUnauthorized:
    return nil, fmt.Errorf("invalid or expired token")
  default:
    return nil, fmt.Errorf("unexpected status %d: %s", resp.StatusCode, string(body))
  }
}

// CheckRBAC performs a SelfSubjectAccessReview to check if the token can list namespaces.
// Returns a result with a warning if permissions are lacking. RBAC failures do not return errors.
func CheckRBAC(clusterURL, token string) (*RBACResult, error) {
  client := newInsecureClient()

  url := strings.TrimRight(clusterURL, "/") + "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"

  ssarBody := `{
  "apiVersion": "authorization.k8s.io/v1",
  "kind": "SelfSubjectAccessReview",
  "spec": {
    "resourceAttributes": {
      "verb": "list",
      "resource": "namespaces"
    }
  }
}`
  req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(ssarBody))
  if err != nil {
    return nil, fmt.Errorf("creating RBAC request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)
  req.Header.Set("Content-Type", "application/json")

  resp, err := client.Do(req)
  if err != nil {
    return &RBACResult{
      Allowed: false,
      Warning: "Unable to check permissions: " + err.Error(),
    }, nil
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return &RBACResult{
      Allowed: false,
      Warning: "Unable to read RBAC response: " + err.Error(),
    }, nil
  }

  if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
    return &RBACResult{
      Allowed: false,
      Warning: fmt.Sprintf("RBAC check returned status %d", resp.StatusCode),
    }, nil
  }

  var ssar selfSubjectAccessReviewResponse
  if err := json.Unmarshal(body, &ssar); err != nil {
    return &RBACResult{
      Allowed: false,
      Warning: "Unable to parse RBAC response",
    }, nil
  }

  result := &RBACResult{Allowed: ssar.Status.Allowed}
  if !ssar.Status.Allowed {
    result.Warning = "Your token may lack permissions to list namespaces. Some features may not work."
  }
  return result, nil
}

// namespacesResponse is a minimal struct for parsing the K8s namespaces list response.
type namespacesResponse struct {
  Items []struct {
    Metadata struct {
      Name string `json:"name"`
    } `json:"metadata"`
    Status struct {
      Phase string `json:"phase"`
    } `json:"status"`
  } `json:"items"`
}

// deploymentsResponse is a minimal struct for parsing the K8s deployments list response.
type deploymentsResponse struct {
  Items []struct {
    Metadata struct {
      Name      string `json:"name"`
      Namespace string `json:"namespace"`
    } `json:"metadata"`
    Spec struct {
      Replicas int32 `json:"replicas"`
      Selector struct {
        MatchLabels map[string]string `json:"matchLabels"`
      } `json:"selector"`
    } `json:"spec"`
    Status struct {
      ReadyReplicas int32 `json:"readyReplicas"`
    } `json:"status"`
  } `json:"items"`
}

// deploymentResponse is a minimal struct for parsing a single K8s deployment response.
type deploymentResponse struct {
  Spec struct {
    Selector struct {
      MatchLabels map[string]string `json:"matchLabels"`
    } `json:"selector"`
  } `json:"spec"`
}

// containerStatus holds container status information for pod status derivation.
type containerStatus struct {
  State struct {
    Waiting *struct {
      Reason string `json:"reason"`
    } `json:"waiting"`
    Running    *struct{} `json:"running"`
    Terminated *struct {
      ExitCode int `json:"exitCode"`
    } `json:"terminated"`
  } `json:"state"`
}

// podsResponse is a minimal struct for parsing the K8s pods list response.
type podsResponse struct {
  Items []struct {
    Metadata struct {
      Name      string `json:"name"`
      Namespace string `json:"namespace"`
    } `json:"metadata"`
    Spec struct {
      NodeName string `json:"nodeName"`
    } `json:"spec"`
    Status struct {
      Phase             string            `json:"phase"`
      PodIP             string            `json:"podIP"`
      ContainerStatuses []containerStatus `json:"containerStatuses"`
    } `json:"status"`
  } `json:"items"`
}

// ListNamespaces returns Active namespaces from the K8s API.
func ListNamespaces(clusterURL, token string) ([]NamespaceInfo, error) {
  client := newInsecureClient()

  apiURL := strings.TrimRight(clusterURL, "/") + "/api/v1/namespaces"
  req, err := http.NewRequest(http.MethodGet, apiURL, nil)
  if err != nil {
    return nil, fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return nil, fmt.Errorf("requesting namespaces: %w", err)
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return nil, fmt.Errorf("reading response body: %w", err)
  }

  if resp.StatusCode != http.StatusOK {
    return nil, fmt.Errorf("K8s API status %d: %s", resp.StatusCode, string(body))
  }

  var nsResp namespacesResponse
  if err := json.Unmarshal(body, &nsResp); err != nil {
    return nil, fmt.Errorf("parsing namespaces response: %w", err)
  }

  var namespaces []NamespaceInfo
  for _, item := range nsResp.Items {
    if item.Status.Phase == "Active" && strings.HasPrefix(item.Metadata.Name, "app") {
      namespaces = append(namespaces, NamespaceInfo{
        Name:   item.Metadata.Name,
        Status: item.Status.Phase,
      })
    }
  }
  return namespaces, nil
}

// ListDeployments returns deployments in a namespace.
func ListDeployments(clusterURL, token, namespace string) ([]DeploymentInfo, error) {
  client := newInsecureClient()

  apiURL := strings.TrimRight(clusterURL, "/") + "/apis/apps/v1/namespaces/" + namespace + "/deployments"
  req, err := http.NewRequest(http.MethodGet, apiURL, nil)
  if err != nil {
    return nil, fmt.Errorf("creating request: %w", err)
  }
  req.Header.Set("Authorization", "Bearer "+token)

  resp, err := client.Do(req)
  if err != nil {
    return nil, fmt.Errorf("requesting deployments: %w", err)
  }
  defer resp.Body.Close()

  body, err := io.ReadAll(resp.Body)
  if err != nil {
    return nil, fmt.Errorf("reading response body: %w", err)
  }

  if resp.StatusCode != http.StatusOK {
    return nil, fmt.Errorf("K8s API status %d: %s", resp.StatusCode, string(body))
  }

  var depResp deploymentsResponse
  if err := json.Unmarshal(body, &depResp); err != nil {
    return nil, fmt.Errorf("parsing deployments response: %w", err)
  }

  var deployments []DeploymentInfo
  for _, item := range depResp.Items {
    deployments = append(deployments, DeploymentInfo{
      Name:          item.Metadata.Name,
      Namespace:     item.Metadata.Namespace,
      Replicas:      item.Spec.Replicas,
      ReadyReplicas: item.Status.ReadyReplicas,
    })
  }
  return deployments, nil
}

// ListPodsForDeployment performs a two-step lookup: fetches the deployment's matchLabels,
// then lists pods matching those labels.
func ListPodsForDeployment(clusterURL, token, namespace, deployName string) ([]PodInfo, error) {
  client := newInsecureClient()

  // Step 1: Get deployment to read matchLabels
  depURL := strings.TrimRight(clusterURL, "/") + "/apis/apps/v1/namespaces/" + namespace + "/deployments/" + deployName
  depReq, err := http.NewRequest(http.MethodGet, depURL, nil)
  if err != nil {
    return nil, fmt.Errorf("creating deployment request: %w", err)
  }
  depReq.Header.Set("Authorization", "Bearer "+token)

  depResp, err := client.Do(depReq)
  if err != nil {
    return nil, fmt.Errorf("requesting deployment: %w", err)
  }
  defer depResp.Body.Close()

  depBody, err := io.ReadAll(depResp.Body)
  if err != nil {
    return nil, fmt.Errorf("reading deployment response: %w", err)
  }

  if depResp.StatusCode != http.StatusOK {
    return nil, fmt.Errorf("K8s API status %d: %s", depResp.StatusCode, string(depBody))
  }

  var dep deploymentResponse
  if err := json.Unmarshal(depBody, &dep); err != nil {
    return nil, fmt.Errorf("parsing deployment response: %w", err)
  }

  if len(dep.Spec.Selector.MatchLabels) == 0 {
    return nil, fmt.Errorf("deployment has no selector labels")
  }

  // Build label selector from all matchLabels keys
  var selectorParts []string
  for k, v := range dep.Spec.Selector.MatchLabels {
    selectorParts = append(selectorParts, k+"="+v)
  }
  selector := strings.Join(selectorParts, ",")

  // URL-encode the selector using net/url.Values
  params := url.Values{}
  params.Set("labelSelector", selector)

  // Step 2: List pods with label selector
  podsURL := strings.TrimRight(clusterURL, "/") + "/api/v1/namespaces/" + namespace + "/pods?" + params.Encode()
  podsReq, err := http.NewRequest(http.MethodGet, podsURL, nil)
  if err != nil {
    return nil, fmt.Errorf("creating pods request: %w", err)
  }
  podsReq.Header.Set("Authorization", "Bearer "+token)

  podsResp, err := client.Do(podsReq)
  if err != nil {
    return nil, fmt.Errorf("requesting pods: %w", err)
  }
  defer podsResp.Body.Close()

  podsBody, err := io.ReadAll(podsResp.Body)
  if err != nil {
    return nil, fmt.Errorf("reading pods response: %w", err)
  }

  if podsResp.StatusCode != http.StatusOK {
    return nil, fmt.Errorf("K8s API status %d: %s", podsResp.StatusCode, string(podsBody))
  }

  var podsList podsResponse
  if err := json.Unmarshal(podsBody, &podsList); err != nil {
    return nil, fmt.Errorf("parsing pods response: %w", err)
  }

  var pods []PodInfo
  for _, item := range podsList.Items {
    status := derivePodStatus(item.Status.Phase, item.Status.ContainerStatuses)
    pods = append(pods, PodInfo{
      Name:       item.Metadata.Name,
      Namespace:  item.Metadata.Namespace,
      NodeName:   item.Spec.NodeName,
      PodIP:      item.Status.PodIP,
      Status:     status,
      Selectable: status == "Running" || status == "Pending",
    })
  }
  return pods, nil
}

// derivePodStatus maps K8s phase and container statuses to a simplified status string.
func derivePodStatus(phase string, containerStatuses []containerStatus) string {
  switch phase {
  case "Succeeded":
    return "Completed"
  case "Failed":
    return "Error"
  case "Unknown":
    return "Unknown"
  }

  // If no container statuses, derive from phase alone
  if len(containerStatuses) == 0 {
    switch phase {
    case "Running":
      return "Running"
    case "Pending":
      return "Pending"
    default:
      return "Unknown"
    }
  }

  // Check container statuses for error conditions
  errorWaitingReasons := map[string]bool{
    "CrashLoopBackOff":           true,
    "ImagePullBackOff":           true,
    "ErrImagePull":               true,
    "CreateContainerConfigError": true,
    "InvalidImageName":           true,
    "RunContainerError":          true,
  }

  for _, cs := range containerStatuses {
    if cs.State.Waiting != nil {
      if errorWaitingReasons[cs.State.Waiting.Reason] {
        return "Error"
      }
      return "Pending"
    }
    if cs.State.Terminated != nil && cs.State.Terminated.ExitCode != 0 {
      return "Error"
    }
  }

  switch phase {
  case "Running":
    return "Running"
  case "Pending":
    return "Pending"
  default:
    return "Unknown"
  }
}


