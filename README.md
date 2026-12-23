# NextArk Skill Vetter-as-a-Service (`nextark-vet-skill-x402`)

Stateless, deterministic pre-install security scanner for AI agent skills (`SKILL.md` + package files), deployed on Cloudflare Workers and metered via **x402 v2 (`$0.05` USDC on Base `eip155:8453`)** with full **Bazaar discovery** metadata.

## Live Endpoints
- `GET https://vet-skill.dswinton123.workers.dev/health` (Free)
- `GET https://vet-skill.dswinton123.workers.dev/offer` (Free — x402 offer + Bazaar JSON schemas)
- `POST https://vet-skill.dswinton123.workers.dev/api/vet-skill` (`$0.05` USDC on Base via x402 v2)

## Detection Parity (Gate 1 Read-Only Static Scanner)
- **BLOCK (`exit_code: 2`):** LeaderboardCoup IOCs (`surge.sh`, `dxgibudget`, `icmhost`, `@tsconfig/strictest`, `etherhiding`), encoded decode-and-exec chains (`base64 -d | sh`, `powershell -enc`, `eval(atob(...))`), vault/browser/Keychain/SSH harvesting, stealth self-tampering, binary executables, vendored `node_modules/*.js`.
- **WARN (`exit_code: 1`):** Remote `curl|sh` (loopback exempt), stealth prompt-injection phrases, `npx -y` auto-install.
- **PASS (`exit_code: 0`):** Clean skill + deterministic SHA-256 manifest digest (byte-identical to NextArk's local Python `vet_skill.py`).

## Local Verification
```bash
npm test
```
