# ls-migrate-audit

Zero-dependency, MIT-licensed Node 24+ CLI that runs **100% locally** to audit Lemon Squeezy integrations before the **2027-03-31** payment cutoff and generate a **PII-redacted** migration blueprint for **Polar**, **Paddle Billing**, or **Creem**.

## Why Local-Only?

- **Zero API Key Custody:** Your `LEMONSQUEEZY_API_KEY` stays strictly in your local environment and talks only to `https://api.lemonsqueezy.com/v1/*` (`GET` read-only, redirect-blocked, timeout `<= 10s`).
- **Offline Static Mode (`$0` API key):** Works with zero credentials by scanning your codebase for Lemon Squeezy REST/JSON:API endpoints, `X-Signature` HMAC webhooks, `variant_id`, `/v1/licenses/*`, and checkout embeds.
- **Fail-Closed PII & Secret Redaction:** `migration-audit.md` and `migration-blueprint.json` scrub customer emails, names, card digits, raw license keys, signed portal URLs, API tokens, and local workstation paths before writing to disk.

## Quick Start

```bash
# 1. Offline static repo scan ($0 API key needed)
npx github:lhphong09t2/ls-migrate-audit . --target polar

# 2. Optional local read-only store segmentation (Card vs PayPal churn risk)
LEMONSQUEEZY_API_KEY=your_read_only_key npx github:lhphong09t2/ls-migrate-audit . --target all --audit-store

# 3. Inspect JSON blueprint without writing files
npx github:lhphong09t2/ls-migrate-audit ./apps/web --target creem --no-write --json
```

## CLI Flags

| Flag | Default | Description |
|---|---|---|
| `[repo-path]` | `.` | Repository directory to scan statically |
| `--target` | `all` | `polar`, `paddle`, `creem`, or `all` |
| `--out-dir` | `.` | Output folder for `migration-audit.md` and `migration-blueprint.json` |
| `--audit-store` | `false` | Opt-in read-only `GET https://api.lemonsqueezy.com/v1/*` store audit |
| `--env-file` | — | Optional local `.env` file to read `LEMONSQUEEZY_API_KEY` from |
| `--max-pages` | `25` | Bounded pagination limit per endpoint (`1..100`) |
| `--timeout-ms` | `8000` | Bounded request timeout in ms (`500..10000`) |
| `--max-depth` | `12` | Bounded directory scan depth (`1..20`) |
| `--json` | `false` | Print redacted `migration-blueprint.json` to stdout |
| `--no-write` | `false` | Skip writing output files |

## Outputs

1. **`migration-audit.md`**: Executive summary (`2027-03-31` cutoff countdown), `file:line` checklist, Card vs PayPal/Non-Card churn segmentation, event mapping matrix, and ready-to-paste webhook/license adapter skeletons.
2. **`migration-blueprint.json`**: Machine-readable redacted inventory (`schemaVersion: 1`) safe to share in async engineering PR threads.

## Async Done-For-You PR Migration

Need the actual migration coded and tested via a clean GitHub PR without meetings or sharing live keys?
Attach only your redacted `migration-audit.md` via [FlowBench Lab — LS Migrate](https://lhphong09t2.github.io/ls-migrate-audit/).

## License

MIT — Copyright (c) 2026 FlowBench Lab
