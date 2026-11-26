# bree-builder

Builds Bree environments from `.bree/environments/*.yml` with BuildKit.

Part of [Bree](https://github.com/benjaminwood/bree). The vision, architecture and decisions live in the home repo, and this repo is cloned into it as `builder/` by `bin/bootstrap`.

```bash
go test ./...
docker build -t bree-builder .
```
