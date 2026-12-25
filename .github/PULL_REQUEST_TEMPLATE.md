## Summary

Describe what changed and why.

## Linked Issue / Finding

- Fixes #

## Security & Architecture Impact

- [ ] No new secrets, tokens, `.env` files, private keys, or personal paths committed
- [ ] Cloud vs. Local LLM routing boundaries remain intact
- [ ] Postgres RBAC least-privilege grants and HITL SHA-256 TOCTOU checks remain intact
- [ ] Docs (`README.md` / `THREAT_MODEL.md`) updated if ports, roles, env vars, or trust boundaries changed

## Verification

- [ ] `python -m unittest discover -s tests -v` passes
- [ ] `python -m compileall -q src tests` passes
- [ ] `bash -n` passes on modified `.sh` / `.command` scripts (if applicable)
- [ ] `docker-compose.yml` parses cleanly (if modified)
- [ ] UTF-8, no BOM, no em-dashes, no hardcoded secret literals in diff

Paste concise test output or notes below:

```text
```
