# Open Delivery Gear - Core

This repository is the home of the core API and feature extensions for the [Open Delivery Gear](https://github.com/open-component-model/open-delivery-gear).

[![REUSE status](https://api.reuse.software/badge/github.com/open-component-model/odg-core)](https://api.reuse.software/info/github.com/open-component-model/odg-core)
![tests](https://github.com/open-component-model/odg-core/actions/workflows/ci.yaml/badge.svg)
![release](https://github.com/open-component-model/odg-core/actions/workflows/release.yaml/badge.svg)

## Index

- [Technology](#technology)
- [Getting Started](#getting-started)
  - [Standalone](#standalone)
  - [Kubernetes in Docker](#kubernetes-in-docker)
- [Network Policies](#network-policies)
- [Documentation](#documentation)
- [Packages](#packages)

## Technology

The core API implements a Python HTTP web server, intended for deployment into a Kubernetes cluster. It features compliance-related automation for software built with the [Open Component Model](https://ocm.software/).

## Getting Started

There are multiple ways to run ODG-Core locally.

### Standalone

The ODG-Core Python HTTP web server can be started locally as a standalone application. It is loosely coupled to the database and Kubernetes-specific components, therefore this option is considered best if you intend to run web server-only features (e.g. adding new endpoints).

#### Dependencies and Setup

First, you need to prepare your local environment. Install `uv` (e.g. `brew install uv`), then run:

```shell
make setup
```

This creates a project-local `.venv` with all dependencies pinned from `uv.lock`. Afterwards you can either prefix commands with `uv run` (e.g. `uv run pytest`) or activate the venv manually.

Common Makefile targets:

| Target | Description |
| --- | --- |
| `make setup` | Create/update `.venv` from lock file |
| `make run-db` | Start a local PostgreSQL instance |
| `make run` | Start the development server |
| `make test` | Run the test suite |
| `make lint` | Run ruff and bandit |
| `make format` | Check code formatting |
| `make build-core` | Build the `odg-core-libs` wheel |
| `make build-clients` | Build `bdba-client` and `odg-client` wheels |
| `make build-docker-local` | Build the OCI image for your local architecture |
| `make build-docker` | Build the OCI image for all supported architectures |
| `make clean` | Remove build artifacts |

#### Running the Web Server

The Makefile features a convenient command to run the ODG-Core web server in a lightweight fashion. This naturally has limitations, as most features will be turned off.
If you want to run specific features, please review the Makefile and build your custom `run` command.

```shell
make run
```

Local development logs are **human-readable by default** (`--no-json-logs` is passed in `Makefile::run`).
To get structured JSON logs (same as delivery-service in production clusters):
```shell
make run JSON_LOGS=1
```
The flag is a per-invocation override, so you can flip it per run without changing any file.

Log level defaults to `INFO` and can be set via the `ODG_LOG_LEVEL` env var (any ODG process),
or the `--log-level` CLI flag for the delivery-service (wins over the env var):
```shell
ODG_LOG_LEVEL=DEBUG make run
```

Extensions always log JSON. To read them locally, pipe through `jq` (non-JSON lines pass through unchanged):
```shell
uv run python -m malware 2>&1 | jq -Rr 'fromjson? // .'
```

### Kubernetes in Docker

To run the ODG-Core web server alongside dependencies and feature extensions, you need to deploy it to a Kubernetes environment.
You can use Kubernetes-in-Docker (KinD) to deploy such a setup locally.

Please refer to [this guide](https://open-component-model.github.io/open-delivery-gear/contents/how-to/01-local-setup.html) to deploy ODG to KinD.

### Dev Container

You can also develop ODG in a [Dev Container](https://code.visualstudio.com/docs/devcontainers/containers). Install the [Dev Containers extension](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-containers) and choose **Reopen in Container** in VS Code.

The Dev Container provides:

* Run & debug:
  * To run the core service, run `Debug: core service`
  * To run an extension, run `Debug: extension` and select the extension
* Pytest integration
* PostgreSQL browser (password: `MyPassword`, see `.devcontainer/compose.yml`)
* Auto-format & lint on save

To work with a KinD cluster:

1. Create the KinD cluster on the host: `kind create cluster --config .devcontainer/kind-config.yml`, which includes `host.docker.internal` as SAN
1. Flatten your kubeconfig into `~/.kube/config`: `kubectl config view --flatten > ~/.kube/config`
1. Open the Dev Container (**Reopen in Container** in VS Code)
1. Open a terminal session. The kubeconfig is refreshed on every shell startup, with `127.0.0.1` replaced by `host.docker.internal`
1. Copy the extensions config: `cp extensions_cfg.yaml extensions_cfg.local.yaml`
1. Adjust the local [configuration and secrets](https://open-component-model.github.io/open-delivery-gear/contents/how-to/00-hybrid-dev-setup.html#configuration-and-secrets) to your needs

To clean up the KinD cluster: `kind delete clusters odg-devcontainer-cluster`

#### Running extensions locally

**Against a delivery-service with OIDC auth (a cluster is available):**

Extensions running outside a pod have no projected SA token at the default path. Use `kubectl create token` to mint a short-lived token for the delivery-service audience and point the extension at it via `ODG_SA_TOKEN_PATH`:

```shell
kubectl create token <extension-sa> -n odg --audience=odg-delivery-service --duration=8h > /tmp/odg-sa-token
ODG_SA_TOKEN_PATH=/tmp/odg-sa-token uv run python -m <extension>
```

Replace `<extension-sa>` with the ServiceAccount name (e.g. `artefact-enumerator`) and `<extension>` with the module name (e.g. `artefact_enumerator`). The `--audience` must match the `audiences` list in the delivery-service's `OidcCfg` (defaults to `odg-delivery-service`).

**Against a locally-run delivery-service with auth disabled (no cluster):**

Start the delivery-service with `--disable-auth` and run the extension with `--disable-auth` too. The service then serves requests anonymously (`AuthType.NONE`) and the extension sends no bearer token:

```shell
uv run python -m <extension> --disable-auth
```

> **Note:** `--disable-auth` is for the API and extensions only — it does **not** make the delivery-dashboard (`odg-ui`) usable. The UI gates on a session token obtained through the login flow and offers no anonymous path, so with auth disabled it stays stuck on the login screen (and `/auth/configs` is empty, leaving nothing to log in with). To use the dashboard locally, run the delivery-service with auth enabled and a real OAuth/OIDC configuration instead.


#### Database TLS

Connections to the delivery database use `sslmode=require` by default: the connection is encrypted and fails if the server does not support TLS (no silent fallback to plaintext). Local databases without TLS (e.g. the plain PostgreSQL of a KinD cluster) must opt out by setting `sslmode: disable` in the `delivery-db` secret:

```yaml
secrets:
  delivery-db:
    local:
      username: postgres
      password: <password>
      sslmode: disable
```

For KinD, put this into `local-setup/kind/secrets-local.yaml` of [open-delivery-gear](https://github.com/open-component-model/open-delivery-gear). The secret name (`local`) must match the one in `local-setup/kind/values.yaml`. Supported values are the PostgreSQL [`sslmode`](https://www.postgresql.org/docs/current/libpq-ssl.html#LIBPQ-SSL-SSLMODE-STATEMENTS) values (`allow`, `disable`, `prefer`, `require`, `verify-ca`, `verify-full`). `make run` is not affected: it passes `--delivery-db-url` directly, which bypasses the secret and uses the PostgreSQL default (`prefer`).

## Network Policies

The `delivery-service` and `extensions` Helm charts ship a namespace-wide `default-deny`
policy (Ingress + Egress) plus tiered per-workload allow policies. Egress is restricted
to cluster DNS, the Kubernetes API, the delivery-service, the delivery database,
the OpenTelemetry collector, and HTTPS (`443`); ingress to the delivery-service is
restricted to same-namespace pods and the configured gateway namespaces.

Tuning knobs (defaults work on upstream Kubernetes, Gardener shoots, and OpenShift):

- `global.netpol.*` in `charts/extensions/values.yaml` (shared by all extension sub-charts)
- `netpol.*` in `charts/delivery-service/values.yaml`
- documented as well in [charts/bootstrapping/values.documentation.yaml](charts/bootstrapping/values.documentation.yaml)

| Knob | Purpose |
| --- | --- |
| `dnsNamespaceLabels` / `dnsPorts` / `dnsNodeLocalIps` | Where and how Cluster-DNS is reachable (CoreDNS `8053`, OpenShift `5353`, NodeLocal DNSCache `169.254.20.10`) |
| `postgresCidrs` | Egress to databases outside the cluster |
| `dbPodLabels` | Pod labels selecting an in-namespace database for the egress tier (empty = `app.kubernetes.io/name=postgresql` + `app.kubernetes.io/component=primary`; replaces, does not merge with, the default) |
| `databaseIngress.enabled` / `databaseIngress.port` | `delivery-service` chart only: renders `allow-ingress-to-delivery-db` for a self-hosted database (default off) |
| `dbClientLabelKey` / `dbClientLabelValue` | Pod label required to connect to a tightened DB policy (`allowExternal: false`) |
| `otlpCollectorLabels` | Selector for the in-namespace OTLP collector |
| `gatewayNamespaceNames` | Extra namespaces allowed to ingress the delivery-service (empty list honoured; unset defaults to `envoy-gateway-system`) |
| `extraEgress` | Raw egress rules appended verbatim (proxies, non-`443` registries, cross-namespace collectors) |

Pod-to-pod traffic on ports other than the listed ones is denied by default.

### Database and network policies

ODG does not ship a database. Under the namespace-wide `default-deny`, the clients
(delivery-service and the DB-consuming extensions) get *egress* from the policies above,
but whoever runs the database must allow the *ingress*:

| Database | Egress (ODG side) | Ingress (your side) |
| --- | --- | --- |
| External / managed (RDS, Cloud SQL, BTP, ...) | `postgresCidrs` must cover the DB's IP range (hostnames resolve via DNS, but the policy matches IPs); other ports or namespaces via `extraEgress` | none in the cluster — control it at the DB's firewall / security group |
| Self-hosted in the same namespace | pods must match `dbPodLabels` (default: Bitnami labels) and listen on `5432` | set `netpol.databaseIngress.enabled=true` in the `delivery-service` chart, or ship your own policy admitting pods labelled `delivery-db-client=true` on `5432` |
| Self-hosted in another namespace | `extraEgress` with a `namespaceSelector` / `podSelector` | policy in the DB's namespace admitting the ODG namespace |

Client pods carry the label `dbClientLabelKey=dbClientLabelValue` (default
`delivery-db-client=true`); your ingress policy should key on it. Keep
`netpol.dbPodLabels` (delivery-service) and `global.netpol.dbPodLabels` (extensions) in sync.
Set `disableDefaultDenyPolicy: true` in the `delivery-service` chart if your platform already
enforces a namespace baseline.

## Documentation

The documentation is hosted [here](https://open-component-model.github.io/open-delivery-gear/index.html).

### Quicklinks

- [Architecture Overview](https://open-component-model.github.io/open-delivery-gear/contents/concepts/00-odg-architecture.html)
- [Onboarding Journey](https://open-component-model.github.io/open-delivery-gear/contents/getting-started/00-introduction.html)
- [Reference Documentation](https://open-component-model.github.io/open-delivery-gear/index.html#references)

### Open-API Specification

Additionally, each ODG-Core instance hosts an Open-API specification.
It is available at:
`https://<odg-core>/api/v1/doc/`

You can also checkout the documentation hosted by the public demo instance, but please be aware that the running version might differ from your installation.

-> [Public ODG Demo Open-API](https://delivery-service.demo.ci.gardener.cloud/api/v1/doc/)

## Packages

ODG-Core publishes multiple software artefacts.
This list provides an overview.

| Name | Type | Description | Location |
| --- | --- | --- | --- |
| `odg-core-libs` | Python Package | Core APIs and functionalities. Contains the ODG web server. | [PyPi](https://pypi.org/project/odg-core-libs/) |
| `odg-client` | Python Package | Python HTTP client library to interact with the ODG-Core API | [PyPi](https://pypi.org/project/odg-client/) |
| `bdba-client` | Python Package | Python HTTP client library to interact with BlackDuck Binary Analysis | [PyPi](https://pypi.org/project/bdba-client/) |
| `odg-core` | OCI Image | Filesystem to run ODG-Core and ODG extensions in cloud environments | [GHCR](https://ghcr.io/open-component-model/odg/images/core) |
| `odg-core` | OCM Component | Software component referencing all delivery artefacts and metadata | [OCM Repo](https://ghcr.io/open-component-model/component-descriptors/ocm.software/open-delivery-gear/core) |

---

<p align="center"><img alt="Bundesministerium für Wirtschaft und Energie (BMWE)-EU funding logo" src="https://apeirora.eu/assets/img/BMWK-EU.png" width="400"/></p>
