# Dump Collection Portal for Kubernetes

A web portal and Go backend for collecting diagnostics from workloads running on **Kubernetes** clusters, using the **signed-in user's own cluster permissions**. It is built and targeted at **OpenShift / Azure Red Hat OpenShift (ARO)**, and most of it is plain Kubernetes. A few pieces are OpenShift-specific; see [Platform support](#platform-support) before deploying anywhere else.

| Diagnostic | What you get |
|---|---|
| **Thread dump** | `jcmd <pid> Thread.print` (or `jstack`) taken N times, M seconds apart, into one text file per pod |
| **Heap dump** | `jcmd GC.heap_dump` (or `jmap -dump`) streamed to the backend as an `.hprof` file |
| **TCP dump** | `tcpdump` run in the target pod's network namespace by a short-lived privileged capture pod; pcap files are collected and offered as a zip |

The portal has two tabs: **Collect Dumps** and **History**.


---

## Contents

- [Platform support](#platform-support)
- [How it works](#how-it-works)
- [Repository layout](#repository-layout)
- [Requirements](#requirements)
- [Configuration](#configuration)
- [Deploying](#deploying)
- [Running locally](#running-locally)
- [API reference](#api-reference)
- [Security model](#security-model)
- [Storage and retention](#storage-and-retention)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)

---

## Platform support

| Area | OpenShift / ARO | Vanilla Kubernetes |
|---|---|---|
| Pod exec, pod and container lookup, access checks (`SelfSubjectAccessReview`), in-cluster ServiceAccount detection | Works | Standard Kubernetes APIs, expected to work (untested) |
| **Login** (`POST /api/auth/validate`) | Works | **Does not work today.** The backend asks `/apis/user.openshift.io/v1/users/~` who the token belongs to, and that API exists only on OpenShift. Needs a code change (see below). |
| Token format | `sha256~…` from `oc whoami -t` | Any bearer token the API server accepts (OIDC, ServiceAccount token from `kubectl create token`) |
| TCP capture pods | Privileged SCC | Namespace with the `privileged` Pod Security level (or your policy engine's equivalent) |
| "Include router pods" (TCP) | Works (`openshift-ingress` / `router-default`) | **Not applicable.** The router namespace and deployment are hard-coded for OpenShift; the option reports no router pods. |
| External access | Route | Ingress, LoadBalancer or port-forward |
| CLI used in this document | `oc` | `kubectl` (same arguments) |
| Container runtime | CRI-O | Capture was built around CRI-O; behaviour on containerd-based clusters is **unverified** |

### What to change for vanilla Kubernetes

1. **Login.** Replace the user lookup in `internal/k8s/client.go` (`ValidateToken`) with `POST /apis/authentication.k8s.io/v1/selfsubjectreviews` (Kubernetes 1.28+) or a `TokenReview`. It must still return the username. This is a small, contained change.
2. **Page wording.** The connect dialog in `web/static/index.html` describes the OpenShift web console ("Copy login command", "Display Token"), and the page scrubs tokens that start with `sha256~` from messages. For other token formats, adjust the instructions and the `scrub()` pattern.
3. **Router option.** Hide it or point it at your ingress controller's namespace and deployment.

Until the login is changed, treat vanilla Kubernetes as **not supported**.

---

## How it works

### Login

There is no server-side session. The browser sends two headers on every call:

```
Authorization: Bearer <cluster token>
X-Cluster: <cluster name from the clusters file>
```

`POST /api/auth/validate` asks the cluster who the token belongs to. The token is kept in the page's memory only. It is never written to browser storage, a URL, a log or an error message.

### Which identity runs the command

Thread and heap dumps need `pods/exec` into the target container. The identity is chosen by `resolveDiagExecAuth`, with the same rule as TCP capture:

| Situation | Identity used for the exec |
|---|---|
| Backend runs **locally** (no ServiceAccount token file) | The **user's token**, against the user's cluster URL |
| Backend runs **in a cluster**, and the user selected that same cluster | The backend **ServiceAccount**, via `https://kubernetes.default.svc` |
| Backend runs in a cluster, the user selected a **different** cluster | **Refused** |
| `DIAG_EXEC_IDENTITY=user` / `HEAPDUMP_EXEC_IDENTITY=user` | Always the user's token |

"In a cluster" means the file `/var/run/secrets/kubernetes.io/serviceaccount/token` exists. "The same cluster" means the API URL of `BACKEND_CLUSTER_NAME` in the clusters file equals the URL of the selected cluster, as an exact string match.

In every case the **user's own token** is used to check that they may `create` on `pods/exec` in the namespace, so the ServiceAccount never lets anyone dump a pod they could not dump themselves.

### Thread dump

1. Check the pod and container are Running (with the user's token).
2. Run a fixed read-only discovery script in the container: find `jcmd`/`jstack`, exactly one Java process, writable `/tmp`.
3. Run `jcmd <pid> Thread.print` N times. Each output must contain `Full thread dump`, otherwise the whole job fails and nothing is kept.
4. Write one `.txt` file under `DIAG_BASE_DIR`. Download is a one-time link.

### Heap dump

1. Same pre-checks and discovery (`jcmd` or `jmap`).
2. Estimate the heap with `jcmd GC.heap_info`. Refuse if it will not fit the size limit, the container's `/tmp`, or the backend disk.
3. Write `/tmp/heapdump-<job>.hprof` **inside the container**, then stream it with `cat` over the exec connection into a `.part` file on the backend.
4. Verify the byte count and the `JAVA PROFILE 1.0` header, rename to `.hprof`, and always delete the file in the container.

There is no extraction loop: the file streams into the backend while the job runs.

### TCP dump

1. The backend creates a privileged capture pod on the **same node** as each target pod. It uses `nsenter` to run `tcpdump` in the target's network namespace and writes pcaps to `/capture` inside the capture pod.
2. When the capture ends the pod prints `EXTRACTION_READY` and stays alive.
3. A background **extraction loop** (every 15 s) sees that, runs `tar cf - -C /capture .` inside the pod, unpacks the stream into `/data/captures/<namespace>/<deployment>/<pod>/<capture-id>/` and deletes the capture pod.
4. Download zips that folder.

The extraction loop only starts when the backend runs **inside a cluster** (a ServiceAccount token exists). Run locally, a capture finishes but stays at "Extracting" forever.

### History

Every collection is recorded as one small JSON file in `HISTORY_DIR`. The list survives backend restarts. A user sees **only the collections they started, on the cluster they are connected to**. Search, filters, sorting and paging are done by the backend.

---

## Repository layout

```
cmd/server/                 main.go: wiring, routes, startup
internal/capture/           TCP capture: sessions, capture pods, extraction loop, cleanup
internal/config/            clusters file loading and the cluster resolver
internal/handlers/          HTTP handlers (navigation, captures, diagnostics, heapdump, history)
internal/middleware/        auth middleware (Bearer token + X-Cluster)
internal/k8s/               Kubernetes API helpers (the token check lives here)
internal/diag/              thread dump engine: exec, JVM discovery, job manager, storage
internal/heapdump/          heap dump engine: size estimate, transfer, verification, job manager
internal/history/           persistent per-user history store, query engine, tickets, TCP mirror
web/static/index.html       the portal (one file: HTML + Tailwind CDN + vanilla JavaScript)
deploy/diag-exec-rbac.yaml  RBAC that lets the backend ServiceAccount exec into pods
```



## Requirements

**Backend**

- Go (the version in `go.mod`).
- Network access from the backend to each cluster's API server.
- A persistent volume mounted at `/data` when running in a cluster.

**Target workloads**

| For | The container image needs |
|---|---|
| Thread dump | `sh`, and `jcmd` or `jstack`; exactly one Java process; writable `/tmp` |
| Heap dump | `sh`, `jcmd` or `jmap`, `cat`, `rm`, `wc` or `stat`; free space in `/tmp`; JVM attach not disabled |
| TCP dump | Nothing: the capture pod does the work |

Distroless and JRE-only images are not supported for thread and heap dumps.

**Users**

- `create` on `pods/exec` in the target namespace.
- Permission to list namespaces, deployments and pods they want to pick from.

**Frontend**

- A modern browser. Tailwind CSS is loaded from `https://cdn.tailwindcss.com`. If your network blocks it, host the Tailwind Play script yourself and change the one `<script src>` in `web/static/index.html`; the page shows a notice when styling is missing.

---

## Configuration

### Clusters

`CLUSTERS_CONFIG_PATH` points to the clusters file (the default is set in `internal/config`). The names in it fill the Cluster dropdown, and each name maps to that cluster's API server URL.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `PORT` | `8080` | HTTP port |
| `CLUSTERS_CONFIG_PATH` | see `internal/config` | Path to the clusters file |
| `BACKEND_CLUSTER_NAME` | none | Name (in the clusters file) of the cluster the backend runs on. **Required in-cluster for thread and heap dumps.** |
| `CAPTURE_IMAGE` | image-registry default | Image used for TCP capture pods |
| `DIAG_BASE_DIR` | `/data/diagnostics` | Thread dump files |
| `DIAG_THREAD_CONCURRENCY` | `6` | Thread dumps running at once |
| `DIAG_MAX_QUEUED` | `20` | Thread dump jobs allowed to wait |
| `DIAG_THREAD_TTL_HOURS` | `168` | Thread dump file retention (7 days) |
| `DIAG_PROD_CLUSTERS` | none | Comma-separated cluster names that require typing the cluster name to confirm |
| `DIAG_EXEC_IDENTITY` | `auto` | `user` = always exec with the user's token |
| `HEAPDUMP_BASE_DIR` | `/data/heapdumps` | Heap dump files |
| `HEAPDUMP_CONCURRENCY` | `1` | Heap dumps running at once |
| `HEAPDUMP_MAX_QUEUED` | `10` | Heap dump jobs allowed to wait |
| `HEAPDUMP_MAX_MB` | `8192` | Upper limit a user can choose for one dump |
| `HEAPDUMP_TTL_HOURS` | `48` | Heap dump file retention |
| `HEAPDUMP_PROD_CLUSTERS` | falls back to `DIAG_PROD_CLUSTERS` | Production clusters needing typed confirmation |
| `HEAPDUMP_EXEC_IDENTITY` | falls back to `DIAG_EXEC_IDENTITY` | As above, for heap dumps |
| `HISTORY_DIR` | `/data/history` | History records |
| `HISTORY_RETENTION_DAYS` | `7` | How long history records are kept |

`/data/captures` (TCP) is **hard-coded** and has no setting.

---

## Deploying

The examples use `kubectl`; on OpenShift, `oc` takes the same arguments. Replace everything in `<angle brackets>`. These manifests are starting points, not tested files: compare them with your own deployment.

### 1. Storage: mount a volume at `/data`

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: dump-portal-data
  namespace: <backend-ns>
spec:
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 100Gi          # largest heap dump you allow + captures + 500 MB free reserve
```

```yaml
# in the backend Deployment's pod spec
containers:
  - name: backend
    volumeMounts:
      - { name: data, mountPath: /data }
volumes:
  - name: data
    persistentVolumeClaim:
      claimName: dump-portal-data
```

- Run **one replica**: job state is held in memory. `ReadWriteOnce` is fine for one.
- One mount at `/data` covers captures, thread dumps, heap dumps and history. Only the backend pod needs it.
- The volume must be writable by the user the pod runs as. On vanilla Kubernetes set `securityContext.fsGroup`; OpenShift assigns a random user ID and group automatically.
- An `emptyDir` works for a test, but everything is lost when the pod restarts.

### 2. Tell the backend which cluster it is on

```bash
kubectl set env deployment/<backend> -n <backend-ns> BACKEND_CLUSTER_NAME=<name-in-clusters-file>
```

### 3. Let the ServiceAccount exec into pods

`deploy/diag-exec-rbac.yaml` creates a `ClusterRole` (`get` and `create` on `pods/exec`) and a `RoleBinding`. Edit the placeholders, then bind it in **each namespace** whose pods should be dumpable:

```bash
kubectl apply -f deploy/diag-exec-rbac.yaml
kubectl create rolebinding tcpdump-thread-dump-exec \
  --clusterrole=tcpdump-thread-dump-exec \
  --serviceaccount=<backend-ns>:<backend-sa> -n <target-ns>
```

The manifest assumes ServiceAccount `tcpdump-backend-sa` in namespace `openshift-tcpdump`. Change both to match yours.

TCP capture also needs rights your existing deployment already grants: creating and deleting capture pods in the backend namespace, reading their logs, and exec into them. Copy those from your current manifests.

### 4. Allow the privileged capture pods (TCP only)

Capture pods use `hostPID` and run privileged.

- **OpenShift:** bind the privileged SCC to the capture ServiceAccount.
- **Kubernetes with Pod Security Admission:** label the backend namespace:
  ```bash
  kubectl label namespace <backend-ns> pod-security.kubernetes.io/enforce=privileged --overwrite
  ```
- **Policy engines (Gatekeeper, Kyverno):** add an exemption for the capture pods.

Thread and heap dumps need none of this: they run `exec` in the target container and create no pods.

### 5. Expose the portal

The portal is plain HTTP on `PORT`. Put HTTPS in front of it in production.

- **OpenShift:** a Route with edge TLS.
- **Kubernetes:** an Ingress, a LoadBalancer Service, or `kubectl port-forward` for a quick test.

Heap dumps can be several GB, so raise the proxy timeouts for downloads:

```bash
# OpenShift Route
oc annotate route <route> haproxy.router.openshift.io/timeout=30m --overwrite
```
```yaml
# ingress-nginx example
metadata:
  annotations:
    nginx.ingress.kubernetes.io/proxy-read-timeout: "1800"
    nginx.ingress.kubernetes.io/proxy-send-timeout: "1800"
```

If the process sets a global `WriteTimeout`, remove or raise it, otherwise large downloads are cut off.

### 6. Check it

```bash
kubectl exec <backend-pod> -n <backend-ns> -- df -h /data          # should show the volume, not the container filesystem
kubectl exec <backend-pod> -n <backend-ns> -- touch /data/.t && echo writable
curl https://<portal-host>/healthz
```

### Multiple clusters

Each backend can only collect from **its own** cluster (the ServiceAccount token is valid there only). To cover clusters A and B, deploy one backend in each and open each cluster's own portal URL. The cluster list can be shared. Alternatively, `DIAG_EXEC_IDENTITY=user` lets one backend run thread and heap dumps on another cluster with the user's token, if the network allows it; TCP capture cannot do this.

---

## Running locally

```bash
export PORT=8080
export CLUSTERS_CONFIG_PATH=./clusters.local.json
export DIAG_BASE_DIR=./diag-data
export HEAPDUMP_BASE_DIR=./heapdump-data
export HISTORY_DIR=./history-data
go run ./cmd/server
```

Open `http://localhost:8080`.

- Locally the **user's token** does the exec, so the machine needs network access to the cluster API server.
- **TCP capture will stay at "Extracting".** The extraction loop does not start without a ServiceAccount token, it talks to `kubernetes.default.svc`, and `/data/captures` is hard-coded. Test TCP in a cluster.
- On Windows, `/data/...` resolves to `C:\data\...`. Use the variables above to keep files inside the project.
- Behind a corporate proxy, tools such as Insomnia must be configured with the proxy; browsers pick it up automatically.

---

## API reference

All `/api/*` routes except `/api/clusters` require both headers (`Authorization: Bearer <token>`, `X-Cluster: <name>`). Errors are JSON `{"error": "..."}`.

> The navigation routes (namespaces, deployments, pods, containers) report an expired token as `502` with `K8s API status 401`; the other routes return a real `401`. The portal treats both as an expired session.

### Cluster and login

| Method | Path | Returns |
|---|---|---|
| GET | `/healthz`, `/readyz` | liveness / readiness (no login) |
| GET | `/api/clusters` | `["cluster-a", ...]` (no login) |
| POST | `/api/auth/validate` | `{valid, username, rbac_warning?}` |

### Navigation

| Method | Path |
|---|---|
| GET | `/api/namespaces` |
| GET | `/api/namespaces/{ns}/deployments` |
| GET | `/api/namespaces/{ns}/deployments/{dep}/pods` |
| GET | `/api/namespaces/{ns}/pods/{pod}/containers` |

### TCP capture

| Method | Path |
|---|---|
| POST | `/api/captures/start` |
| GET | `/api/captures/{id}/status` |
| POST | `/api/captures/{id}/stop` |
| POST | `/api/captures/{id}/retry` |
| GET | `/api/captures/{id}/pods/{pod}/download` (zip) |

### Thread dump

| Method | Path |
|---|---|
| POST | `/api/diagnostics/start` |
| GET | `/api/diagnostics/status?ids=a,b` |
| POST | `/api/diagnostics/{id}/cancel` |
| POST | `/api/diagnostics/{id}/ticket` returns `{"url": "/download/diag/<ticket>"}` |
| GET | `/download/diag/{ticket}` (no headers; the ticket is the credential) |

### Heap dump

| Method | Path |
|---|---|
| POST | `/api/heapdump/start` (requires `acknowledged_risk: true`) |
| GET | `/api/heapdump/status?ids=a,b` |
| POST | `/api/heapdump/{id}/cancel` |
| POST | `/api/heapdump/{id}/ticket` |
| GET | `/download/heapdump/{ticket}` |

### History

| Method | Path |
|---|---|
| GET | `/api/history?search=&type=&status=&sort=&dir=&page=&page_size=` returns `{items, total, page, page_size, pages, retention_days}` |
| POST | `/api/history/{id}/ticket` (thread and heap results, also after a restart) |
| GET | `/download/history/{ticket}` |

`type`: `thread`, `heap`, `tcp`. `status`: `pending`, `running`, `completed`, `failed`, `cancelled`. Sort keys: `started_at` (default), `job_id`, `type`, `status`, `namespace`, `pod`, `container`, `requested_by`, `cluster`, `duration`, `size`. Page size is capped at 100.

### Download tickets

A plain browser link cannot send a `Bearer` header, so downloads use a one-time ticket: an authenticated `POST .../ticket` returns a URL that works once, for two minutes.

### Trying the login with curl

```bash
curl -X POST "$BASE/api/auth/validate" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Cluster: cluster-a"
```

On OpenShift get a token with `oc whoami -t`. On Kubernetes, `kubectl create token <serviceaccount> -n <ns>` gives a ServiceAccount token (login on vanilla Kubernetes needs the change described in [Platform support](#platform-support)).

---

## Security model

- **Tokens** live in page memory only: not in storage, URLs, logs or error text. Backend text shown in the page is rendered as plain text, never as HTML. Error text is scrubbed of OpenShift-style (`sha256~…`) tokens only.
- **Authorization is enforced by the backend.** Every request re-validates the token, and `pods/exec` permission is checked with the **user's** token even when a ServiceAccount runs the exec.
- **Ownership.** History, status, cancel and download are limited to the user who started the job, on the cluster it was started on.
- **Heap dumps contain everything in memory** (passwords, tokens, personal data). They require an explicit acknowledgement, are limited to one at a time, and on production clusters require typing the cluster name. Downloads are audit-logged (`... AUDIT: download job=... owner=...`).
- **Production confirmation.** Clusters listed in `DIAG_PROD_CLUSTERS` / `HEAPDUMP_PROD_CLUSTERS` need the exact cluster name typed.
- **Input safety.** Names that end up in URLs and paths are validated, exec commands are passed as argument lists (no shell interpolation of user input), and history downloads are confined to the configured dump folders.
- **TLS verification to the cluster API is skipped** (`InsecureSkipVerify`), because internal clusters often use self-signed certificates. Fix this with the cluster CA before relying on it over untrusted networks.
- **Use HTTPS** for the portal in production.
- **Privileged capture pods** run with `hostPID` on the target's node. Restrict who can use TCP capture accordingly.

---

## Storage and retention

| What | Where | Kept |
|---|---|---|
| TCP captures | `/data/captures/<ns>/<dep>/<pod>/<capture-id>/` | existing capture cleanup (7 days) |
| Thread dumps | `DIAG_BASE_DIR/thread/<ns>/<dep>/<pod>/<job-id>/` | 7 days |
| Heap dumps | `HEAPDUMP_BASE_DIR/<ns>/<dep>/<pod>/<job-id>/` | 48 hours |
| History records | `HISTORY_DIR/*.json` | 7 days |

A history row whose file was already removed shows **File expired** with no Download button. Failed and cancelled jobs leave no files.

After a backend restart:
- thread and heap jobs that were still running are shown as **failed** with an "Interrupted" message;
- TCP captures the backend no longer knows are shown as failed;
- finished jobs stay downloadable.


---

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Login fails with "unexpected status 404" | Not an OpenShift cluster. The login uses an OpenShift-only API; see [Platform support](#platform-support). |
| TCP capture stuck on "Extracting" locally | The extraction loop only runs in a cluster. Test in a cluster. |
| `401 missing authorization token` | `Authorization` header missing or not `Bearer <token>` (with a space) |
| `400 unknown cluster` | `X-Cluster` is not a name returned by `/api/clusters` |
| `502 K8s API status 401` after login | Token expired; get a new one |
| "BACKEND_CLUSTER_NAME is not set" | Set it on the backend deployment, or use `DIAG_EXEC_IDENTITY=user` |
| "…only supported on the cluster where the backend is deployed" | You picked another cluster than the backend's own. See [Multiple clusters](#multiple-clusters). |
| "the backend ServiceAccount is not allowed to exec" | Missing RoleBinding in that namespace. See [Deploying](#3-let-the-serviceaccount-exec-into-pods). |
| "Your account cannot 'create' pods/exec" | The user lacks access in that namespace |
| "neither jcmd nor jstack was found" | The image has no JDK tools |
| "found N Java processes" | More than one JVM in the container; not supported |
| "ACTION NEEDED: could not delete /tmp/heapdump-..." | The file could not be removed from the container; run the `kubectl exec ... rm -f` command shown |
| Capture pod rejected / not created | Pod Security or policy engine blocks privileged pods. See [step 4](#4-allow-the-privileged-capture-pods-tcp-only). |
| History not saved across restarts | `HISTORY_DIR` is not writable; the backend logs `history: ... is not writable` and keeps history in memory |
| Timeout from Insomnia, browser works | Corporate proxy. Configure it in Insomnia. |
| Page looks unstyled | `cdn.tailwindcss.com` is blocked. Host the Tailwind script locally. |

Useful log prefixes: `diag:`, `heapdump:`, `history:`, plus `AUDIT` lines for downloads.

---

## Known limitations

- **Vanilla Kubernetes login is not implemented yet** (see [Platform support](#platform-support)).
- **Single replica.** Job state is in memory.
- **One cluster per backend** for TCP capture, and for thread and heap dumps when the ServiceAccount does the exec.
- **One Java process per container**; no JRE-only or distroless images for thread and heap dumps.
- **A heap dump pauses the JVM.** A long pause can fail liveness probes and restart the pod. The dump needs free space in the container's `/tmp`, which may count against the pod's ephemeral-storage limit.
- **TCP capture is OpenShift-oriented**: privileged capture pods, the router option, and a CRI-O based container lookup. Containerd clusters are untested.
- **TCP downloads are loaded into browser memory** by the page before saving.
- **Older collections** (started before history was installed) are not listed.
- **Closing the tab does not cancel server-side jobs**; History shows the final state.
- **Windows local runs** are for thread and heap dumps only (see [Running locally](#running-locally)).
- **The page title and wording** still say "ARO Dump Collection Portal" and describe the OpenShift console; change them in `web/static/index.html` if you deploy elsewhere.

---

## Contributing

Use a branch per change and run `go build ./... && go vet ./... && go test ./...` before opening a pull request. Keep secrets, real cluster URLs and tokens out of the repository.



