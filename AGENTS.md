# PocketShift Master Build Rules

- Build PocketShift v1.0.0 as a lightweight, zero-cost, OpenShift-inspired Local Cloud, DevOps & AI Workbench.
- Core services must stay low-RAM (256m cap per core container); optional catalog services must run on-demand via Docker Compose profiles (0 RAM until installed).
- Never modify, overwrite, or delete user project files. Mount current directory read-only (`/workspace:ro`) and keep all runtime/generated state strictly inside `.pocketshift/` or `dist/`.
- Never hardcode secrets, require paid keys, or load external CDNs in the offline Web Console or static website.
- Run containers as non-root (`USER 1000:1000`) and ensure `./scripts/verify.sh` passes before finishing.
