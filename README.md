# CSPSmith

> **Developer-First Content Security Policy (CSP) & Security Headers Linter, XSS Bypass Simulator & Nonce Hardener with Embedded Bento Grid Studio**  
> Built with **zero external runtime dependencies** in TypeScript & Node.js.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![TypeScript: 5.7](https://img.shields.io/badge/TypeScript-5.7-3178C6.svg)](https://www.typescriptlang.org/)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-10b981.svg)](package.json)
[![Author](https://img.shields.io/badge/Architect-Jatin%20Sharma-10b981.svg)](https://jatinsh.netlify.app/)

---

## Why CSPSmith?

Strict `Content-Security-Policy`, `HSTS`, `frame-ancestors`, and `Permissions-Policy` headers stop XSS and clickjacking cold, yet misconfigurations like `'unsafe-inline'`, `'unsafe-eval'`, missing `base-uri`, or wildcard `data:` sources silently leave apps exposed. **CSPSmith** audits security header bundles, simulates 6 real browser attack vectors, and generates hardened nonce-based Next.js configs.

- **12 Deterministic Browser Security Rules (`CSP-001`–`CSP-012`):** Audits `script-src`, `unsafe-eval`, wildcards, `object-src`, `base-uri`, clickjacking, HSTS, `form-action`, `Permissions-Policy`, `nosniff`, and violation reporting.
- **6-Vector Attack Bypass Simulator:** Tests Inline XSS, `eval()` gadgets, `data:` script injection, invisible iframe clickjacking, `<base>` tag hijacking, and HTTP downgrade.
- **Automated Nonce Hardener & Next.js Codegen:** Generates `nonce-__CSP_NONCE__` + `'strict-dynamic'` `next.config.mjs` security header arrays.
- **Embedded Bento Grid Studio (`Port 7575`):** Dark-mode glassmorphic UI with Circular SVG Health Gauge, live attack simulator, custom CSP tester, and JSON export.

---

## Installation & Quickstart

```bash
git clone https://github.com/raghav1924/cspsmith.git
cd cspsmith
npm install
npm test
```

### Launch the Bento Grid Studio

```bash
npm run studio
# Live at http://localhost:7575
```

### CLI Usage

```bash
node dist/cli.js presets
node dist/cli.js audit legacy-xss-exposed --fail-under 80
node dist/cli.js audit strict-nonce-hardened --md
```

---

## License

MIT License. Crafted by **[Jatin Sharma](https://jatinsh.netlify.app/)**.
