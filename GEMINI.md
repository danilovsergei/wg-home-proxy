# Project Context

- **Repository:** `wg-home-proxy`
- **Default branch:** `main`
- **SDKs / toolchains:** `go` (1.22+ in CI/Dockerfile, zero external modules), `docker` / `docker-compose`
- **Subprojects:**
  - `proxy/`: Stdlib Go transparent pooling proxy (`vpn-pool-proxy`) and unit tests
  - `scripts/`: WireGuard container init firewall script (`iptables.sh`)
  - `coredns/`: Read-only mounted CoreDNS `Corefile`

## Delivery & Verification

- **Single source of truth:** `.agents/delivery.json` drives the global Antigravity hook (`~/.gemini/config/hooks/delivery_guard.py`), `verify_all.sh`, `.githooks/pre-commit`, and `.githooks/pre-push`.
- Run full verification locally with `./verify_all.sh` (or `./verify_all.sh --suite proxy` / `--suite scripts`).
- Avoid hardcoded `/home/<user>` paths; rely on `PATH`.
- Protected high-risk paths in `.agents/delivery.json`: `scripts/iptables.sh`, `.github/workflows/`, `*.sql`, `migrations/`, keystores.
- One-time setup after cloning: `git config core.hooksPath .githooks`.

## Artifact Rebuilds

- Published multi-arch Docker image (`linux/amd64`, `linux/arm64`) is built and pushed to `ghcr.io/danilovsergei/wg-home-proxy` by `.github/workflows/release.yml` on `workflow_dispatch`.
- Local image build check: `docker build -t wg-home-proxy:test .`.
