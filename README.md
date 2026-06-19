# Secure Kubernetes Access with Kerberos Authentication
### Real-Time Project Documentation — Zero to End

**Project type:** Enterprise Identity & Access Management (IAM) integration for DevOps/Platform Engineering
**Core technologies:** MIT Kerberos (KDC), Kubernetes (kubeadm), Webhook Token Authentication, GSSAPI/SPNEGO, RBAC, Apache `mod_auth_gssapi`
**Difficulty:** Intermediate–Advanced
**Time to complete:** 1–2 days (first time), 3–4 hrs (repeat build)

---

## 1. Why This Project Exists

Kubernetes does **not** support Kerberos authentication natively. There is no `--kerberos` flag on `kube-apiserver`. Most tutorials stop at "use a ServiceAccount token" or "use OIDC," which sidesteps a very real enterprise problem:

> *"We already have Active Directory / MIT Kerberos as our identity source. We don't want a second identity system for Kubernetes."*

This project solves that problem the way it's actually solved in the field: by building a **Webhook Token Authenticator** — a small trusted service that sits beside `kube-apiserver`, accepts the opaque bearer token Kubernetes hands it, validates it as a real Kerberos/SPNEGO ticket against the KDC, and tells Kubernetes who the user is. Kubernetes then applies normal RBAC on top.

As a bonus phase, the same Kerberos realm is reused to protect a sample application running *inside* the cluster with browser-style Kerberos Single Sign-On (SPNEGO), which is the other common ask in enterprises ("can users hit our internal app without typing a password, like they do with internal SharePoint/Jira?").

This gives you one project that genuinely demonstrates:
- Kerberos protocol mechanics (KDC, principals, keytabs, TGT/ST, SPNEGO)
- Kubernetes authentication internals (Webhook Token Authentication, `TokenReview` API, `client-go` exec credential plugins)
- RBAC design
- Reverse-proxy SSO patterns (`mod_auth_gssapi`)
- Real troubleshooting (clock skew, SPN mismatches, keytab permissions) — the stuff interviewers actually probe on

---

## 2. Architecture

### 2.1 High-level component diagram

```mermaid
flowchart LR
    subgraph KDC["Kerberos KDC Server (kdc01)"]
        K[krb5kdc + kadmind<br/>Realm: EXAMPLE.COM]
    end

    subgraph Client["Admin Workstation"]
        U[alice@EXAMPLE.COM<br/>runs kinit, kubectl]
        EXEC[Kerberos exec-credential<br/>plugin]
    end

    subgraph Master["k8s-master"]
        API[kube-apiserver]
        WH[Kerberos Webhook<br/>Authenticator service<br/>:9443]
    end

    subgraph Worker["k8s-worker(s)"]
        POD1[Sample App Pod]
        SIDE[Apache + mod_auth_gssapi<br/>sidecar]
    end

    U -- "1. kinit (get TGT)" --> K
    U -- "2. kubectl get pods" --> EXEC
    EXEC -- "3. request Service Ticket<br/>for HTTP/k8s-api" --> K
    EXEC -- "4. Bearer: <SPNEGO token>" --> API
    API -- "5. TokenReview{spec.token}" --> WH
    WH -- "6. validate ticket via<br/>own keytab (GSSAPI accept)" --> WH
    WH -- "7. TokenReview{status: user, groups}" --> API
    API -- "8. RBAC check + response" --> U

    BUSER[Browser / curl --negotiate] -- "kinit'd user hits app" --> SIDE
    SIDE -- "validates against<br/>HTTP/app keytab" --> SIDE
    SIDE -- "proxies if authenticated" --> POD1
```

### 2.2 The two authentication flows in plain English

**Flow A — `kubectl`/API access via Kerberos (the main project)**
1. User runs `kinit alice@EXAMPLE.COM` → gets a Ticket Granting Ticket (TGT) from the KDC.
2. A custom `kubectl` **exec credential plugin** silently asks the KDC for a Service Ticket for `HTTP/k8s-api.example.com`, wraps it as a SPNEGO token, and hands it to `kubectl` as a bearer token.
3. `kube-apiserver` doesn't understand Kerberos itself — it just forwards that opaque token to our **webhook authenticator** via the `TokenReview` API.
4. The webhook holds the keytab for `HTTP/k8s-api.example.com`. It uses GSSAPI to *accept* the security context, which cryptographically proves the token is a real ticket issued by the KDC for that user.
5. The webhook returns the Kerberos principal (`alice@EXAMPLE.COM`) and group mappings to `kube-apiserver`.
6. `kube-apiserver` applies normal **RBAC** as if it were any other authenticated user.

**Flow B — Kerberos SSO for an app on the cluster (bonus phase)**
1. Same KDC, different service principal: `HTTP/app.example.com`.
2. An Apache `mod_auth_gssapi` sidecar in front of the app pod validates incoming SPNEGO tokens from browsers/curl and forwards authenticated requests to the app container.

### 2.3 Why a webhook and not "native" Kerberos support

Kubernetes' authentication chain only understands: X.509 client certs, static tokens, bootstrap tokens, OIDC, ServiceAccount tokens, and **webhook tokens**. Webhook token authentication is the only extension point flexible enough to plug in an arbitrary protocol like Kerberos — which is exactly why this pattern (and not some hidden "Kerberos mode") is how real organizations bridge AD/Kerberos into Kubernetes.

---

## 3. Tech Stack

| Layer | Tool/Component |
|---|---|
| Identity | MIT Kerberos 5 (krb5-kdc, krb5-admin-server) |
| Container runtime | containerd |
| Orchestration | Kubernetes 1.30 via kubeadm |
| CNI | Calico |
| Webhook authenticator | Python 3 + `gssapi` library |
| kubectl auth plugin | Python 3 + `gssapi`, `client.authentication.k8s.io/v1` exec plugin |
| SSO reverse proxy | Apache httpd + `mod_auth_gssapi` |
| Time sync | chrony (mandatory — Kerberos fails with >5 min clock skew) |
| OS | Ubuntu 22.04 LTS (all nodes) |

---

## 4. Prerequisites & Lab Topology

You need **3 machines** minimum (VirtualBox/VMware VMs, or cloud VMs — same steps either way):

| Hostname | Role | Suggested IP | RAM |
|---|---|---|---|
| `kdc01.example.com` | Kerberos KDC + Admin server | 192.168.56.10 | 1 GB |
| `k8s-master.example.com` | Kubernetes control plane | 192.168.56.11 | 2 GB |
| `k8s-worker.example.com` | Kubernetes worker | 192.168.56.12 | 2 GB |

> If you only have one machine: run all three roles as separate VMs under VirtualBox with a Host-Only or Bridged network, or use 3 cloud VMs in the same VPC/subnet. Minikube is **not recommended** for this specific project because Kerberos SPNs are tied to real hostnames and a single-node setup hides exactly the networking issues this project is meant to teach.

**On every node**, add all three hosts to `/etc/hosts` (or set up real DNS — DNS is better but `/etc/hosts` is fine for a lab):

```
192.168.56.10  kdc01.example.com kdc01
192.168.56.11  k8s-master.example.com k8s-master k8s-api.example.com
192.168.56.12  k8s-worker.example.com k8s-worker
```

> `k8s-api.example.com` is a **service name**, not a real extra host — it resolves to the master's IP. Kerberos service principals are bound to this name, so if you ever put the API server behind a load balancer, this is the name the LB should answer to.

**On every node**, sync time and disable swap (Kubernetes requirement):

```bash
sudo apt update && sudo apt install -y chrony
sudo systemctl enable --now chrony
sudo swapoff -a
sudo sed -i '/ swap / s/^/#/' /etc/fstab
```

---

## 5. Phase 1 — Build the Kerberos KDC (`kdc01`)

```bash
sudo apt update
sudo apt install -y krb5-kdc krb5-admin-server krb5-config
# Debian/Ubuntu installer will prompt for:
#   Default Kerberos realm:        EXAMPLE.COM
#   Kerberos servers for realm:    kdc01.example.com
#   Administrative server:         kdc01.example.com
```

Replace `/etc/krb5.conf` with: (see `configs/krb5.conf` in this project — copy it to **every** node, not just the KDC)

```ini
[libdefaults]
    default_realm = EXAMPLE.COM
    dns_lookup_realm = false
    dns_lookup_kdc = false
    ticket_lifetime = 24h
    renew_lifetime = 7d
    forwardable = true
    rdns = false

[realms]
    EXAMPLE.COM = {
        kdc = kdc01.example.com
        admin_server = kdc01.example.com
    }

[domain_realm]
    .example.com = EXAMPLE.COM
    example.com = EXAMPLE.COM
```

Edit `/etc/krb5kdc/kdc.conf` (see `configs/kdc.conf`):

```ini
[realms]
    EXAMPLE.COM = {
        database_name = /var/lib/krb5kdc/principal
        admin_keytab = FILE:/etc/krb5kdc/kadm5.keytab
        acl_file = /etc/krb5kdc/kadm5.acl
        key_stash_file = /etc/krb5kdc/stash
        max_life = 10h 0m 0s
        max_renewable_life = 7d 0h 0m 0s
        master_key_type = aes256-cts
        supported_enctypes = aes256-cts:normal aes128-cts:normal
    }
```

Allow the admin principal full rights — `/etc/krb5kdc/kadm5.acl` (see `configs/kadm5.acl`):

```
*/admin@EXAMPLE.COM *
```

Create the realm database (you'll be asked for a master KDC password — store it safely, e.g. in a password manager):

```bash
sudo kdb5_util create -s -r EXAMPLE.COM
sudo systemctl restart krb5-kdc krb5-admin-server
sudo systemctl enable krb5-kdc krb5-admin-server
```

### 5.1 Create principals (users + services)

```bash
sudo kadmin.local
```
Inside the `kadmin.local` shell:

```
addprinc admin/admin
addprinc alice
addprinc bob
addprinc HTTP/k8s-api.example.com
addprinc HTTP/app.example.com
ktadd -k /root/k8s-api.keytab HTTP/k8s-api.example.com
ktadd -k /root/app.keytab HTTP/app.example.com
listprincs
quit
```

`alice`/`bob` are human users (they'll be prompted for a password — this becomes their Kerberos login password). The two `HTTP/...` principals are **service principals**: their keytabs will be copied to the webhook authenticator and to the SSO sidecar respectively. Treat these keytab files like private keys — `chmod 600`, never commit them to git.

Securely copy the keytabs off the KDC:
```bash
scp /root/k8s-api.keytab user@k8s-master:/etc/kubernetes/kerberos/
scp /root/app.keytab user@k8s-worker:/etc/kerberos-sso/
```

---

## 6. Phase 2 — Bootstrap the Kubernetes Cluster

Run on **both** `k8s-master` and `k8s-worker` unless noted:

```bash
# Kernel prerequisites
cat <<EOF | sudo tee /etc/modules-load.d/k8s.conf
br_netfilter
EOF
sudo modprobe br_netfilter
cat <<EOF | sudo tee /etc/sysctl.d/k8s.conf
net.bridge.bridge-nf-call-iptables = 1
net.ipv4.ip_forward = 1
EOF
sudo sysctl --system

# containerd
sudo apt install -y containerd
sudo mkdir -p /etc/containerd
containerd config default | sudo tee /etc/containerd/config.toml
sudo sed -i 's/SystemdCgroup = false/SystemdCgroup = true/' /etc/containerd/config.toml
sudo systemctl restart containerd

# kubeadm / kubelet / kubectl
sudo apt-get install -y apt-transport-https ca-certificates curl gpg
curl -fsSL https://pkgs.k8s.io/core:/stable:/v1.30/deb/Release.key \
  | sudo gpg --dearmor -o /etc/apt/keyrings/kubernetes-apt-keyring.gpg
echo 'deb [signed-by=/etc/apt/keyrings/kubernetes-apt-keyring.gpg] https://pkgs.k8s.io/core:/stable:/v1.30/deb/ /' \
  | sudo tee /etc/apt/sources.list.d/kubernetes.list
sudo apt-get update
sudo apt-get install -y kubelet kubeadm kubectl
sudo apt-mark hold kubelet kubeadm kubectl
```

**On `k8s-master` only:**

```bash
sudo kubeadm init \
  --pod-network-cidr=192.168.0.0/16 \
  --apiserver-advertise-address=192.168.56.11 \
  --control-plane-endpoint=k8s-api.example.com

mkdir -p $HOME/.kube
sudo cp -i /etc/kubernetes/admin.conf $HOME/.kube/config
sudo chown $(id -u):$(id -g) $HOME/.kube/config

kubectl apply -f https://raw.githubusercontent.com/projectcalico/calico/v3.27.0/manifests/calico.yaml
```

Copy the `kubeadm join ...` command printed at the end of `kubeadm init` and run it (with `sudo`) on `k8s-worker`.

Verify:
```bash
kubectl get nodes -o wide
# both nodes should show Ready
```

---

## 7. Phase 3 — Build the Kerberos Webhook Token Authenticator

This is the heart of the project: a tiny HTTPS service that speaks the Kubernetes `TokenReview` protocol on one side and GSSAPI on the other.

**On `k8s-master`:**

```bash
sudo apt install -y python3-pip libkrb5-dev
sudo pip3 install gssapi
```

The full source is in `webhook/kerberos_webhook_authenticator.py` in this project. Key points to understand (don't just copy-paste — this is the part interviewers will ask about):

- Kubernetes sends a `POST` to the webhook URL with body:
  ```json
  {"apiVersion":"authentication.k8s.io/v1","kind":"TokenReview","spec":{"token":"<base64 SPNEGO blob>"}}
  ```
- The webhook must respond with `status.authenticated` plus `status.user.username` / `status.user.groups`.
- The webhook authenticates the *token*, not a password — it does this by holding the keytab for `HTTP/k8s-api.example.com` and calling `gss_accept_sec_context`, which only succeeds if the token was genuinely issued by the KDC for that exact service principal.
- Group mapping in this project is a static dict for clarity — in a real deployment, replace `GROUP_MAP` with an LDAP/AD group lookup.

Generate a self-signed TLS cert for the webhook's HTTPS listener (the API server requires HTTPS for the webhook endpoint):

```bash
sudo mkdir -p /etc/kubernetes/kerberos-webhook-tls
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout /etc/kubernetes/kerberos-webhook-tls/tls.key \
  -out /etc/kubernetes/kerberos-webhook-tls/tls.crt \
  -days 365 -subj "/CN=k8s-api.example.com"
sudo cp /etc/kubernetes/kerberos-webhook-tls/tls.crt /etc/kubernetes/pki/webhook-ca.crt
```

Run the webhook as a systemd service so it survives reboots — create `/etc/systemd/system/kerberos-webhook.service`:

```ini
[Unit]
Description=Kerberos Webhook Token Authenticator for Kubernetes
After=network.target

[Service]
Environment=KRB5_KTNAME=/etc/kubernetes/kerberos/k8s-api.keytab
ExecStart=/usr/bin/python3 /opt/kerberos-webhook/kerberos_webhook_authenticator.py
Restart=always
User=root

[Install]
WantedBy=multi-user.target
```

```bash
sudo mkdir -p /opt/kerberos-webhook
sudo cp webhook/kerberos_webhook_authenticator.py /opt/kerberos-webhook/
sudo systemctl daemon-reload
sudo systemctl enable --now kerberos-webhook
sudo systemctl status kerberos-webhook
```

---

## 8. Phase 4 — Wire the Webhook into `kube-apiserver`

Create `/etc/kubernetes/webhook-config.yaml` (a kubeconfig-formatted file, *not* a Kubernetes object — see `manifests/webhook-config.yaml`):

```yaml
apiVersion: v1
kind: Config
clusters:
  - name: kerberos-webhook
    cluster:
      certificate-authority: /etc/kubernetes/pki/webhook-ca.crt
      server: https://127.0.0.1:9443/authenticate
users:
  - name: kube-apiserver
contexts:
  - name: webhook
    context:
      cluster: kerberos-webhook
      user: kube-apiserver
current-context: webhook
```

Edit the static pod manifest `/etc/kubernetes/manifests/kube-apiserver.yaml`. Add these two flags to the `command:` list:

```yaml
    - --authentication-token-webhook-config-file=/etc/kubernetes/webhook-config.yaml
    - --authentication-token-webhook-cache-ttl=2m0s
```

Since `kube-apiserver` runs as a static pod, it can only see files that are already mounted. Add a `hostPath` volume + `volumeMount` for `/etc/kubernetes/webhook-config.yaml` (most kubeadm setups already mount the whole `/etc/kubernetes` directory tree, in which case no change is needed — verify with `kubectl -n kube-system describe pod kube-apiserver-k8s-master` after editing).

The kubelet watches this file and **automatically restarts** `kube-apiserver` within ~30–60 seconds of saving it. Watch the rollout:

```bash
watch crictl ps   # or: watch kubectl get pods -n kube-system
```

If the API server doesn't come back, check `/var/log/pods/.../kube-apiserver/*.log` or `journalctl -u kubelet` — almost always a YAML indentation or file-path typo.

---

## 9. Phase 5 — RBAC: Map Kerberos Identities to Permissions

See `manifests/rbac.yaml`:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kerberos-admins-binding
subjects:
  - kind: User
    name: alice@EXAMPLE.COM
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: kerberos-viewers-binding
subjects:
  - kind: User
    name: bob@EXAMPLE.COM
    apiGroup: rbac.authorization.k8s.io
roleRef:
  kind: ClusterRole
  name: view
  apiGroup: rbac.authorization.k8s.io
```

```bash
kubectl apply -f manifests/rbac.yaml
```

`alice` gets cluster-admin, `bob` gets read-only — proving the webhook's identity claim flows all the way through to real, enforced Kubernetes permissions.

---

## 10. Phase 6 — Client Side: the `kubectl` Kerberos Plugin

On the **admin workstation** (can be your laptop, or a 4th VM — anywhere `kubectl` runs):

```bash
sudo apt install -y krb5-user python3-pip libkrb5-dev
sudo pip3 install gssapi
```

Copy `client/kerberos_exec_plugin.py` to `/usr/local/bin/kerberos-exec-plugin.py` and `chmod +x` it. Get a fresh kubeconfig (start from the cluster's CA + endpoint, strip the embedded admin cert, and add an `exec` user):

```yaml
apiVersion: v1
kind: Config
clusters:
  - name: kerberos-cluster
    cluster:
      server: https://k8s-api.example.com:6443
      certificate-authority: /etc/kubernetes/pki/ca.crt   # copy this from k8s-master
contexts:
  - name: alice@kerberos-cluster
    context:
      cluster: kerberos-cluster
      user: alice-kerberos
current-context: alice@kerberos-cluster
users:
  - name: alice-kerberos
    user:
      exec:
        apiVersion: client.authentication.k8s.io/v1
        command: /usr/local/bin/kerberos-exec-plugin.py
        interactiveMode: Never
```

```bash
export KUBECONFIG=~/alice-kerberos-config.yaml
kinit alice@EXAMPLE.COM
kubectl get pods --all-namespaces
```

`kubectl` will silently invoke the plugin on every API call; the plugin asks the KDC (via the TGT cached by `kinit`) for a fresh `HTTP/k8s-api.example.com` service ticket each time and hands it over as the bearer token. No password is ever typed into `kubectl` or stored in the kubeconfig.

---

## 11. Phase 7 (Bonus) — Kerberos SSO for an App Running *on* the Cluster

This phase proves the same KDC can also do classic enterprise SSO for a web app, using the `HTTP/app.example.com` keytab you generated earlier.

See `manifests/sample-app-spnego.yaml`. Summary of what it does:
- Deploys a sample backend app container (any simple HTTP app) plus an **Apache `mod_auth_gssapi` sidecar** container in the same Pod.
- The sidecar listens on port 80, requires a valid SPNEGO negotiation (`AuthType GSSAPI`), and reverse-proxies authenticated requests to `localhost:8080` (the app container).
- The `app.keytab` is mounted from a Kubernetes `Secret`.
- Exposed via a `Service` + `Ingress` at `app.example.com`.

> Stock Apache images (e.g. `httpd`, `bitnami/apache`) do **not** ship `mod_auth_gssapi`. Build a custom image first using `manifests/sso-sidecar-image/Dockerfile`:
> ```bash
> cd manifests/sso-sidecar-image
> docker build -t <your-registry>/apache-gssapi:latest .
> docker push <your-registry>/apache-gssapi:latest
> ```
> Then update the `gssapi-sidecar` container image in `sample-app-spnego.yaml` to point at it.

```bash
kubectl create secret generic app-keytab --from-file=app.keytab=/etc/kerberos-sso/app.keytab -n default
kubectl apply -f manifests/sample-app-spnego.yaml
```

Test from a kinit'd machine:
```bash
kinit alice@EXAMPLE.COM
curl --negotiate -u : http://app.example.com/
```
You should get a `200 OK` with no password prompt. Without a valid Kerberos ticket, you'll get `401 Unauthorized`.

---

## 12. End-to-End Validation Checklist

- [ ] `kinit alice@EXAMPLE.COM` succeeds, `klist` shows a valid TGT
- [ ] `kubectl get pods` (via exec plugin) succeeds for `alice` with full access
- [ ] Same command for `bob` succeeds but `kubectl delete pod ...` is denied (RBAC `view` only)
- [ ] Expired/no Kerberos ticket → `kubectl` returns `Unauthorized`
- [ ] `curl --negotiate -u :` against the sample app succeeds when kinit'd, fails with `401` when not
- [ ] `kubectl logs -n kube-system kube-apiserver-k8s-master` shows no repeated webhook errors
- [ ] Webhook service survives a reboot of `k8s-master` (`systemctl is-enabled kerberos-webhook`)

---

## 13. Troubleshooting Guide

| Symptom | Likely cause | Fix |
|---|---|---|
| `kinit: Clock skew too great` | Node clocks differ by >5 min | Install/restart `chrony` on all nodes |
| `Server not found in Kerberos database` | SPN typo, or no DNS/hosts entry | Confirm `addprinc HTTP/<exact-fqdn>` matches the hostname used in the URL exactly |
| Webhook always returns `authenticated: false` | Wrong/missing `KRB5_KTNAME`, or keytab doesn't match SPN | `klist -k /path/to/keytab` to verify principal name inside the keytab |
| `kube-apiserver` CrashLoops after editing static manifest | YAML indentation error, or webhook-config path not mounted | `journalctl -u kubelet -f` while reapplying; fix indentation; confirm hostPath mount |
| `kubectl` exec plugin: `GSSError: No Kerberos credentials available` | Forgot `kinit`, or `KRB5CCNAME` not visible to the plugin's environment | Run `kinit` in the same shell/session; check `klist` |
| `curl --negotiate` gets 401 from Apache sidecar | `mod_auth_gssapi` can't read the keytab, or wrong file permissions | Keytab Secret mount must be readable by the Apache process user (commonly `www-data`) |
| Works once, fails on retry | Replay cache / clock drift between repeated requests | Ensure chrony is actually syncing (`chronyc tracking`), not just installed |

---

## 14. Security Hardening Notes (mention these in interviews)

- Keytabs are equivalent to plaintext passwords for their principal — store as Kubernetes `Secrets` with RBAC restricting who can `get`/`describe` them, and as `chmod 600` files outside the cluster.
- Always run the webhook authenticator over TLS with a properly issued (not self-signed, in production) certificate — `kube-apiserver` will refuse an invalid CA otherwise.
- Set `--authentication-token-webhook-cache-ttl` deliberately: too long delays revocation, too short hammers the webhook on every request.
- Rotate service keytabs periodically (`kadmin: ktadd` again) and reload affected services — Kerberos doesn't have a clean "revoke" primitive, rotation is your control.
- Principle of least privilege: don't default new users to `cluster-admin`; map Kerberos groups (from AD if you migrate from MIT KDC) to scoped `ClusterRole`/`Role` bindings.
- The static `GROUP_MAP` in this lab is a placeholder. In production, back it with an LDAP/AD group lookup so RBAC stays in sync with your existing identity governance.

---

## 15. What to Say About This on a Resume / in an Interview

> *"Designed and implemented a Kerberos-to-Kubernetes identity bridge using a custom Webhook Token Authenticator, enabling engineers to authenticate to a kubeadm-provisioned cluster with existing Kerberos credentials instead of separate static tokens. Built a `client-go` exec credential plugin for transparent SPNEGO-based `kubectl` authentication, and extended the same Kerberos realm to provide SSO for an internal application via an `mod_auth_gssapi` reverse-proxy sidecar."*

Talking points an interviewer may probe:
- Why Kubernetes can't do Kerberos natively, and what webhook token auth actually is
- The TGT → Service Ticket → SPNEGO token chain
- Why clock sync matters cryptographically (replay protection windows)
- How you'd swap the static `GROUP_MAP` for real AD group lookups
- How you'd make this highly-available (multiple webhook replicas behind a Service, not a single systemd unit)

---

## 16. Project File Structure

```
kerberos-k8s-project/
├── README.md                              # this file
├── configs/
│   ├── krb5.conf                          # copy to every node
│   ├── kdc.conf                           # KDC server only
│   └── kadm5.acl                          # KDC server only
├── webhook/
│   └── kerberos_webhook_authenticator.py  # runs on k8s-master
├── client/
│   └── kerberos_exec_plugin.py            # runs on admin workstation
└── manifests/
    ├── webhook-config.yaml                # kube-apiserver webhook config
    ├── rbac.yaml                          # ClusterRoleBindings
    ├── sample-app-spnego.yaml             # bonus phase: SSO'd app
    └── sso-sidecar-image/
        └── Dockerfile                     # custom Apache + mod_auth_gssapi image
```

## 17. References for Going Deeper

- MIT Kerberos documentation: https://web.mit.edu/kerberos/krb5-latest/doc/
- Kubernetes Webhook Token Authentication: https://kubernetes.io/docs/reference/access-authn-authz/authentication/#webhook-token-authentication
- Kubernetes client-go credential plugins: https://kubernetes.io/docs/reference/access-authn-authz/authentication/#client-go-credential-plugins
- `mod_auth_gssapi`: https://github.com/gssapi/mod_auth_gssapi
- Python `gssapi` library: https://pypi.org/project/gssapi/
