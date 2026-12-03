# bree-builder

Bree's build system. It turns a repository's `.bree/environments/*.yml` into
an OCI image that agent workspaces boot from: every step cached by the content
it depends on, steps that can run services such as Postgres beside them, and
service data, like a seeded database, cached as layers of its own.

It's part of [Bree](https://github.com/breehq/bree). The format is documented
in [environment definitions](https://github.com/breehq/bree/blob/main/docs/reference/environment-definitions.md),
and the design in ADRs [0016](https://github.com/breehq/bree/blob/main/docs/decisions/0016-environment-builds.md),
[0023](https://github.com/breehq/bree/blob/main/docs/decisions/0023-build-executor.md),
[0025](https://github.com/breehq/bree/blob/main/docs/decisions/0025-build-secrets.md)
and [0026](https://github.com/breehq/bree/blob/main/docs/decisions/0026-current-snapshots.md).

## Why not BuildKit

Bree used BuildKit first. In BuildKit's model a step is one container running
one command, with nothing beside it, so a step can't seed a database, build a
search index from fixtures, or do anything else that needs a running service.
That work could only happen at boot, uncached. BuildKit's parts (a content
store, snapshotters, differs) were what we needed; its model wasn't. So the
builder has its own executor, built from the same kinds of parts: overlayfs,
OCI layers, runc and a registry.

## How a build runs

```
 bree-core ──▶ bree-builder ──────────────▶ registry (per organization)
               parse, key, look up           step results: manifests tagged by key
               schedule the misses           layers: OCI blobs
                    │                        images: assembled from those layers
                    ▼                                    ▲
               bree-executor pods ───────────────────────┘
               one organization at a time;
               overlayfs + runc, a network
               namespace and egress proxy per step
```

1. **The source.** The core sends a git ref, or an archive of a task's
   workspace. The builder stores it by content, per organization, and reports
   each environment it defines with its digest.
2. **The plan.** The builder parses the definition, computes every step's key,
   and looks each one up in the registry. A hit is one manifest request.
3. **The misses** go to executor pods in dependency order, in parallel where
   the graph allows. Two builds that need the same key run it once.
4. **The image** is a manifest assembled from the base and the layers of the
   steps the environment uses. Nothing is uploaded twice, and images have a
   fixed creation time, so an unchanged build has the same digest.
5. **The runtime** (services, the warm stage, resources) goes back to the core,
   which boots the image on Agent Substrate, warms it and snapshots it.

## Steps and keys

A step runs a command on the layers of the steps it `needs`. Its output is
everything it changed, captured as a layer once its services have stopped.

What a step sees and what its key covers are set separately. `inputs` puts
source files in `/workspace`, and an input marked `key: false` is on disk but
not in the key. A seed step can see the whole app and still rerun only when
the seeds or migrations change.

A step's key is a hash of:

- the builder's rules version;
- its definition, canonicalized: command, environment, working directory,
  network, services (with their image digests, configuration and the data they
  start on) and output filter;
- the base image's digest;
- the content IDs of its parents' layers: a digest of each file's path, mode,
  link target and content, never its times;
- the content of its keyed inputs.

The key covers what the parents produced, not how they were defined. A parent
that reruns and writes the same bytes leaves its children cached. A key names
one result, and the same key is never built twice in an organization.

Resources aren't in the key: they choose where a step runs, not what it makes.

Every step that reruns says why in its log (`[bree] runs because …`): the
input files added, changed or removed, or which of its fields, services, base
or parents' layers changed since it last ran.

## Services and their data

A step lists the services it runs, and they start before its command, each
waited for by its ready check or port:

- **A command service** runs in the step's own container.
- **An image service** runs from its own image, in a sibling container that
  joins the step's network namespace, so the step reaches it on localhost.

An image service can declare a `data` path. That directory is an overlay of
the data layers earlier steps left, with a writable layer on top. When the
step ends, its services are stopped gracefully (SIGTERM, a grace period, then
SIGKILL), so a database's files are captured after a clean shutdown. The
writable layer becomes a data layer of its own, cached with the step. A later
step that runs the same service starts it on that data, and workspaces start
their services on the data of the steps they're built from.

## Two caches

- **Step results** are pure: found by key and never changed.
- **Tool caches** are incremental. A step that names one and has to rerun
  starts from the cache's layers instead of from nothing, so `bundle install`
  or `npm ci` only does what changed. A cache is a base layer plus up to three
  increments, starting again from its base when they run out or after 48
  hours. Tool caches never decide whether a step runs, and only builds the
  organization trusts, such as its default branch, write them.

## The executor

`bree-executor` runs steps. It's a Go program in this repository, running as a
pod the builder creates.

**Root file system.** Each step's root is an overlayfs mount: its parents'
layers are the read-only lowers, each extracted once into the executor's local
cache, and the writable upper is the step's output. Overlays are mounted with
the kernel's newer mount API (`fsopen` and one `fsconfig` call per lower), so
the number of layers isn't capped by the length of a `lowerdir=` option. In a
user namespace, overlay metadata goes in `user.*` xattrs (`userxattr`).

**Layers** are gzipped OCI layer tarballs, so images are assembled from them
with no conversion. Overlay whiteouts, as device nodes or xattrs, become OCI
`.wh.` entries and back. Hard links, xattrs, file capabilities and modes are
kept. Extraction is confined to its target directory with `openat2`.

**Containers** run with runc, from an OCI runtime spec the executor writes,
under the default seccomp profile. A step container's first process is the
executor's own init, which reaps and holds it. Commands run in it with
`runc exec`, so services and the command share one container's view.

**Network.** Each step has its own network namespace, joined to the
executor's by a veth pair with NAT out, behind a firewall that drops private
and reserved ranges, the cluster's included. Connections to ports 80 and 443
are redirected to the executor's egress proxy. It reads the host each one
names (the TLS server name or the HTTP `Host`), checks it against the build's
egress policy, resolves it itself and connects only to a public address. A
step with `network: false` has loopback only.

**Secrets** never reach a step as a value it can keep (ADR 0025). For hosts
an organization granted a credential, the egress proxy intercepts TLS with a
CA made for that step and adds the credential to requests. A mounted secret is
a file on a tmpfs at `/run/secrets` for the one step that lists it, and only
in builds of the default branch unless an owner approves. Logs are masked, and a step that prints a
mounted secret or leaves it in its layer fails.

**Local cache.** Extracted layers are kept by diff ID, per organization,
verified, installed atomically, leased while in use and pruned by size and
age. A step's writable layer joins the cache when it's captured, so the next
step on the same node doesn't extract it again. The cache lives on a
PersistentVolumeClaim per organization and size, which outlives the pod: with
a local StorageClass, the next executor is scheduled on the same node and
starts warm.

## The registry is the cache index

Everything lives in the organization's repository in the registry: layers are
OCI blobs, step results are manifests tagged by key (the step's layers, its
service data layers, and a config holding its outcome), and tool caches are
manifests tagged `tool-cache-<name>`. The builder keeps no database of
results, so it can scale to zero too.

Results no build has used for 30 days, and expired or evicted tool caches, are
deleted; the registry's own collection reclaims the blobs nothing references.

## Scheduling

- **Executors scale to zero.** They're pods the builder creates through the
  Kubernetes API, leased to one organization at a time and deleted after 10
  minutes idle. A restarted builder adopts the executors already running.
- **Sizes.** A step's `resources` pick an executor of that size class, whose
  pod requests them, and limit the step's container to them.
- **Builds are jobs.** A dropped connection reattaches and replays what it
  missed, a core restart resumes its builds, and a step whose executor is lost
  is retried on another, up to three attempts.
- **Quotas** belong to the install's operator: executors at once and registry
  storage, per organization. A quota file the builder can't read refuses every
  build.

## Security boundaries

- **Only bree-core calls the builder,** with its service-account token,
  checked by TokenReview. The builder never calls Substrate.
- **Only the builder reaches an executor.** An executor's API takes only the
  token the builder gave its pod, and the NetworkPolicy
  `bree-executor-ingress`, without which the builder runs no executor, admits
  only the builder. The install's network plugin must enforce NetworkPolicy.
- **Everything is per organization:** sources, caches, registry repositories,
  executors. Nothing built for one organization can satisfy another's.
- **Isolation tiers.** An executor needs root over a kernel, and the tier
  decides how that kernel is shared. `privileged` runs executor pods on shared
  nodes, for an install serving one organization and for development. `vm`
  will run one organization per pod under a VM runtime class (Kata on KVM);
  it isn't built yet.

## Observability

Every log line is JSON with `org_id`, `environment`, `build_id` and `tree`.
Each step's outcome is one `step finished` line (`status` ran, cached or
failed, with its key, seconds, time waiting for an executor and attempts), and
a rerun's reason is a `step runs` line. Cache hit rates and step times are
queries over those lines. Executors log how long they took to start and the
size of their layer cache.

## Layout

| Path | What it is |
|---|---|
| `cmd/bree-builder` | The builder's server |
| `cmd/bree-executor` | The executor |
| `cmd/bree-registry-credentials` | A kubelet credential provider for the registry |
| `internal/spec` | The one parser for environment definitions |
| `internal/digest` | An environment's digest and contents (ADRs 0022, 0026) |
| `internal/build` | Walks the step graph: keys, results, tool caches, image assembly |
| `internal/results`, `internal/gc` | Step results in the registry, and their collection |
| `internal/executors`, `internal/quota` | Executor pods, their claims, and quotas |
| `internal/step` | One step's lifecycle on an executor |
| `internal/overlay`, `internal/layer` | overlayfs mounts; OCI layers to and from overlay directories |
| `internal/sandbox`, `internal/stepnet`, `internal/egress` | runc and its init; a step's network; the egress proxy |
| `internal/cache` | The executor's cache of extracted layers |
| `deploy/bree-builder.yaml` | The deployment |

## Development

```bash
go test ./...
CGO_ENABLED=1 go test -race ./...
docker build -t bree-builder .
```

The executor's tests need a privileged pod and a real file system: build them
with `CGO_ENABLED=0 go test -c`, copy them into one, and run them with
`BREE_OVERLAY_TEST_DIR`, `BREE_SANDBOX_TEST_DIR` or `BREE_STEP_TEST_DIR` set.
Without those they skip. In the home repo, `bin/dev builder` builds and deploys
the builder to the dev cluster. Read [AGENTS.md](AGENTS.md) before changing
anything.

## License

[PolyForm Shield 1.0.0](LICENSE.md): you may use, change and run Bree for
any purpose except providing a product that competes with it.
