# bree-builder

Builds Bree environments from `.bree/environments/*.yml`: steps run by content key on executor pods it creates, and images are assembled from their layers in the registry (ADR 0023).

Part of [Bree](https://github.com/benjaminwood/bree). The vision, architecture and decisions live in the home repo, and this repo is cloned into it as `builder/` by `bin/bootstrap`.

```bash
go test ./...
docker build -t bree-builder .
```
