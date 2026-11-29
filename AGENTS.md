# AGENTS.md: bree-builder

Builds environments ([ADRs 0016](https://github.com/benjaminwood/bree/blob/main/docs/decisions/0016-environment-builds.md) and [0023](https://github.com/benjaminwood/bree/blob/main/docs/decisions/0023-build-executor.md)): parses `.bree/environments/*.yml`, runs each step by key on executor pods it creates for the organization, and assembles the image from their layers. `bree-executor`, the program those pods run, lives here too. It copies image services' images into the organization's registry, and stores sources (git refs it fetches, and archives of task workspaces) in a per-organization store, by content. For each source it reports the environments it defines and each one's digest: what its build reads (ADR 0022).

## Read first

This repo is one project of Bree. The rules that apply to every Bree repo are in the home repo:

- `../AGENTS.md` when this repo is checked out inside the home repo, or [benjaminwood/bree/AGENTS.md](https://github.com/benjaminwood/bree/blob/main/AGENTS.md)
- [docs/architecture.md](https://github.com/benjaminwood/bree/blob/main/docs/architecture.md), [docs/decisions/](https://github.com/benjaminwood/bree/tree/main/docs/decisions), and the format in [docs/reference/environment-definitions.md](https://github.com/benjaminwood/bree/blob/main/docs/reference/environment-definitions.md)

## Scope

- **Only bree-core calls it,** with its service-account token, which the builder checks by TokenReview. The builder never calls Substrate; the core turns images into templates and warm tags.
- **Executors are the builder's alone.** It creates them, gives each a token, and is the only caller of their API. An executor runs one organization's steps and refuses others'.
- **Everything is scoped per organization:** sources, cache mounts, registry repositories. Nothing built for one organization can satisfy another's.
- **Builds receive no secrets.** A step that needs a credential gets it through the egress gateway.

## Working here

- Go. `go test ./...`; before committing, `CGO_ENABLED=1 go test -race ./...`.
- `internal/spec` is the one parser for environment definitions. Change it with the format reference in the home repo.
- `internal/digest` names what an environment is built from: its definition, the files its inputs match, the agent layer and `digest.Rules`. Change `Rules` whenever the same inputs would build a different image, and widen the digest whenever a build starts reading something new.
- `internal/build` walks the step graph: keys, results in the registry (`internal/results`), tool caches, executors (`internal/executors`), and image assembly.
- The executor: `internal/layer` (OCI layers to and from overlay directories, whiteouts both ways, extraction confined with `openat2`), `internal/overlay` (the kernel's mount API), `internal/sandbox` (runc and the container's init), `internal/stepnet` (a network namespace per step), `internal/cache` (extracted layers per organization), `internal/step` (one step's lifecycle), `internal/executor` (its API), `cmd/bree-executor`.
- The executor's tests need a privileged pod: build them with `CGO_ENABLED=0 go test -c`, copy them into one, and run them with `BREE_OVERLAY_TEST_DIR`, `BREE_SANDBOX_TEST_DIR` or `BREE_STEP_TEST_DIR` set to a directory on a real file system (not the container's overlay). Without those they skip.
- `deploy/bree-builder.yaml` is the deployment; the home repo's `bin/dev builder` builds and deploys it.
- `internal/gc` deletes step results unused for the retention period (it records when each is used, in the state directory) and evicted or expired tool caches. It deletes manifests; the registry reclaims unreferenced blobs itself (`bin/dev registry-gc` in dev), and must be restarted after, since its blob descriptor cache still lists what it deleted. Executors prune their own layer cache by size and age. The cache is on a PersistentVolumeClaim per organization, size class and slot (`internal/executors/claims.go`), from `--executor-storage-class`; the builder deletes a claim whose node can't take its executor, and claims unused for `--executor-cache-max-age`.
- `internal/quota` reads the operator's quotas (`--quotas`, the ConfigMap `bree-builder-quotas`): executors per organization and registry storage, measured by `internal/gc`. A quota file that can't be read refuses builds.
- Registry calls authenticate with the Docker config the pod mounts (`DOCKER_CONFIG`, `internal/registryauth`); the builder gives executors the same Secret. `cmd/bree-registry-credentials` is a kubelet credential provider giving nodes (the kubelet and Substrate's atelet) the registry's credentials; `bin/dev registry-auth` installs it in the dev cluster.
- Log JSON with `org_id`, `environment`, `build_id` and `tree` (ADR 0015). Never log a secret. Each step's outcome is one `step finished` line (`status` ran, cached or failed, with `key`, `seconds`, `waited_seconds` for an executor and `attempts`), its output `step output` lines, and a rerun's reason a `step runs` line (`why`). `internal/build/explain.go` keeps what each step's key was made of, per organization and environment in the state directory, to name what changed. Executors log `executor ready` (`seconds` to start) and `layer cache` (size, hourly).

## Status

Executors (ADR 0023): steps with services and service data, keys with unkeyed inputs, tool caches, executor pods leased per organization and deleted when idle, images assembled from registry layers. Version 0 definitions build on them too (the dev smoke). Step containers run with the default seccomp profile. An executor's API takes only the token the builder gave its pod, and its egress proxy only connections from its steps; the NetworkPolicy `bree-executor-ingress` is a second layer, and the builder runs no executor without it. The install's network plugin must enforce NetworkPolicy (`bin/dev` checks). Steps reach public hosts only, on ports 80 and 443 through the executor's egress proxy (`internal/egress`) under the build's policy; the firewall in `internal/stepnet` drops everything private. Builds are jobs that survive dropped connections and resume after a core restart; results and tool caches are collected; executors' caches live on claims; the operator's quotas limit executors and registry storage; every step's outcome, and why a step reran, is logged. Not yet: the `vm` isolation tier, credentials for steps through the proxy.

Before executors:

Working end to end with the core: parse and validate, fetch a git ref and read the definition from its tree, build with `sh -e` steps, push with a fixed creation time (an unchanged build has the same digest), stream step events, copy image services' images into the organization's registry (ADR 0021), and report the runtime (services, warm stage, resources) for the core's warm stage. Sources by content with a flat tree manifest, from git or from a workspace archive, with each environment's digest.

Deferred, with what should make us pick each up: the home repo's [docs/deferred.md](https://github.com/benjaminwood/bree/blob/main/docs/deferred.md). For this repo: blobs in object storage, trusted-only writes to tool caches, egress for steps through Bree's gateway.
