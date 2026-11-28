# AGENTS.md: bree-builder

Builds environments ([ADR 0016](https://github.com/benjaminwood/bree/blob/main/docs/decisions/0016-environment-builds.md)): parses `.bree/environments/*.yml`, compiles each definition to BuildKit LLB, runs it on the organization's BuildKit daemon, and pushes the image. It copies image services' images into the organization's registry, and stores sources (git refs it fetches, and archives of task workspaces) in a per-organization store, by content. For each source it reports the environments it defines and each one's digest: what its build reads (ADR 0022).

## Read first

This repo is one project of Bree. The rules that apply to every Bree repo are in the home repo:

- `../AGENTS.md` when this repo is checked out inside the home repo, or [benjaminwood/bree/AGENTS.md](https://github.com/benjaminwood/bree/blob/main/AGENTS.md)
- [docs/architecture.md](https://github.com/benjaminwood/bree/blob/main/docs/architecture.md), [docs/decisions/](https://github.com/benjaminwood/bree/tree/main/docs/decisions), and the format in [docs/reference/environment-definitions.md](https://github.com/benjaminwood/bree/blob/main/docs/reference/environment-definitions.md)

## Scope

- **Only bree-core calls it,** with its service-account token, which the builder checks by TokenReview. The builder never calls Substrate; the core turns images into templates and warm tags.
- **It's BuildKit's only client.** Tenants never reach a daemon or choose a frontend.
- **Everything is scoped per organization:** sources, cache mounts, registry repositories. Nothing built for one organization can satisfy another's.
- **Builds receive no secrets.** A step that needs a credential gets it through the egress gateway.

## Working here

- Go. `go test ./...`; before committing, `CGO_ENABLED=1 go test -race ./...`.
- `internal/spec` is the one parser for environment definitions. Change it with the format reference in the home repo.
- `internal/digest` names what an environment is built from: its definition, the files its inputs match, the agent layer and `digest.Rules`. Change `Rules` whenever the same inputs would build a different image, and widen the digest whenever a build starts reading something new.
- `internal/compile` builds the LLB. A step's layer is a diff of what it changed; parents come through content-keyed copies so keys follow content.
- `deploy/bree-builder.yaml` is the deployment; the home repo's `bin/dev builder` builds and deploys it.
- Log JSON with the organization, environment, build and tree (ADR 0015). Never log a secret.

## Status

Working end to end with the core: parse and validate, fetch a git ref and read the definition from its tree, compile, build with `sh -e` steps, push with a fixed creation time (an unchanged build has the same digest), stream step events, copy image services' images into the organization's registry (ADR 0021), and report the runtime (services, warm stage, resources) for the core's warm stage. Sources by content with a flat tree manifest, from git or from a workspace archive, with each environment's digest.

Deferred, with what should make us pick each up: the home repo's [docs/deferred.md](https://github.com/benjaminwood/bree/blob/main/docs/deferred.md). For this repo: per-organization daemons, rootless BuildKit, blobs in object storage, trusted-only writes to tool caches, egress for steps through Bree's gateway.
