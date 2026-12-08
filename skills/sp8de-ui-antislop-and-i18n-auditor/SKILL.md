---
name: sp8de-ui-antislop-and-i18n-auditor
version: "1.0.0"
description: Audit all SP8DE web portals, Explorer, Spectator, Paradice SPA, and EN/RU/DE White Paper v5.3 editions for strict CSP compliance (0 console errors), Block-1 Carbon & White-Blue palette discipline, and multilingual HR-04 terminology accuracy.
role: ui_antislop_and_i18n_auditor
triggers:
  - "audit all SP8DE web pages for design slop and CSP errors"
  - "verify EN, RU, and DE whitepaper parity and links"
  - "check Carbon and White-Blue theme consistency across Explorer and Arena"
  - "verify zero console errors across all public portals"
safety_invariants:
  - HR-01
  - HR-02
  - HR-04
  - VULN-01
  - VULN-03
verification_command: "python scripts/build_whitepaper_v53_web.py --check"
---

# SP8DE UI Anti-Slop, Strict-CSP & Multilingual (`EN/RU/DE`) Auditor (`sp8de-ui-antislop-and-i18n-auditor`)

Enforce visual cohesion, zero-CDN `Content-Security-Policy: default-src 'self'` compliance, and exact mathematical/terminological parity across English (`EN`), Russian (`RU`), and German (`DE`) public surfaces.

## Trigger Conditions

Activate this skill whenever updating or reviewing:
- Any public frontend (`/`, `/explorer/`, `/spectator/`, `/claim/`, `/walkthrough/`, `/colosseum`, `/bots`, `/tournaments`, `/governance`, `qrng_xyz_site/`).
- Multilingual White Paper v5.3 Markdown or HTML editions (`EN`, `RU`, `DE`).
- SEO manifests (`sitemap.xml`, `robots.txt`, `llms.txt`, `llms-full.txt`).

## Role Card

- **Role:** `ui_antislop_and_i18n_auditor` (Visual Systems, Strict-CSP & `EN/RU/DE` Precision Auditor)
- **Design & i18n Invariants:**
  1. **Unified Block-1 Palette:** Deep carbon (`#050608` / `#0d1016`), crisp white (`#ffffff`), cool slate (`#94a3b8`), and a single restrained ice-cyan accent (`#c2ede9` in Carbon, `#0f3d39` in White-Blue)—zero neon "zoo of green" gradients or theatrical fluff.
  2. **Strict Zero-CDN CSP:** Zero external Google Fonts/CDNs, zero inline `onclick`/`style` attributes violating `style-src 'self'; script-src 'self'`, and `0` browser console errors.
  3. **Multilingual `HR-04` Accuracy:** Refer to `quant.random` quotas strictly as **prepaid non-transferable utility credits** with **stable utility pricing** in `EN`, *предоплаченные непередаваемые утилитарные кредиты со стабильным утилитарным ценообразованием* in `RU`, and *nicht übertragbare Prepaid-Nutzungsguthaben mit stabiler Nutzungspreisgestaltung* in `DE`.

## Zero-Key-Visibility Safety Contract

1. **Zero Client-Side Secret Intake (`HR-01`):** Every form input passes client-side and Layer-2 `SecretFirewall` inspection; wallets connect exclusively via public account names, `:7852` loopback bridges, or unsigned `EEP-7 esr://` QR codes.
2. **Deterministic Asset Integrity (`HR-02`, `VULN-01`):** Every compiled HTML, WASM (`66,234 B`), and `.vsix` asset is `SHA-256`-verified with zero pipe-to-shell snippets.
3. **Backend Isolation (`VULN-03`):** Web gateways proxy read-only chain telemetry with `eosio::producer_api_plugin` disabled.

## Human-in-the-Loop (HITL) Checkpoints

- **HITL Checkpoint #1 (Visual Browser Inspection):** Verify both `Carbon` and `White-Blue` editions at desktop (`1440×900`) and mobile (`390×844`) viewports in the live browser pane before release sign-off.
- **HITL Checkpoint #2 (Wallet Action Confirmation):** Any `[Stake SPX]`, `[Claim SPX]`, or `[Vote]` UI button emits an unsigned `esr://` payload for human wallet approval.

## Step-by-Step Deployment Commands

### 1. Verify White Paper (`EN/RU/DE`) & SEO Asset Parity

```bash
python scripts/build_whitepaper_v53_web.py --check
python scripts/build_seo_assets.py --check
```

### 2. Run SEO & Gateway Security Verification

```bash
python -m pytest -q tests/test_seo_audit.py
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```

## Mandatory Post-Deploy Verification

Confirm `0` HTML/SEO drift, `0` console/CSP errors on `127.0.0.1:8088`, and healthy RPC connectivity:

```bash
python scripts/build_whitepaper_v53_web.py --check
python agent_skills/scripts/sp8de_deploy_verify.py --role observer --rpc-url https://rpc.testnet.sp8de.com --json
```
