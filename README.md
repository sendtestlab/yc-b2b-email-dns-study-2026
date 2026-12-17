# 2026 YC B2B Startup Email Infrastructure & DNS Security Study (n = 1,371)

Reproducible Node.js DNS audit script and domain-level dataset measuring live MX providers, inline email security gateways, SPF (including RFC 7208 duplicate-record permerrors), DMARC enforcement, and BIMI adoption across **1,371 resolved active Y Combinator B2B startup domains** (1,400 sampled; 0 TXT lookup errors; queried 2026-12-15).

- **Full write-up & charts:** https://sendtestlab.com/data/b2b-email-infrastructure-dns-study/
- **Free live DNS checker (zero domains stored):** https://sendtestlab.com/cold-email-domain-checker/

## Key Findings (December 2026, n = 1,371 Resolved Domains)

| Metric | Overall (n=1,371) | 1–10 Staff (n=617) | 251+ Staff (n=58) |
| :--- | :---: | :---: | :---: |
| Google Workspace MX | 92.4% (1,267) | — | — |
| Microsoft 365 MX | 3.9% (54) | — | — |
| Inline Security Gateways (Proofpoint, Area 1, Mimecast) | 0.5% (7) | 0.0% (0) | 6.9% (4) |
| Enforced Outbound DMARC (`p=quarantine` or `p=reject`) | 60.3% (827) | 50.4% | 91.4% (53) |
| Missing DMARC | 8.2% (112) | — | — |
| Duplicate `v=spf1` Permerrors (RFC 7208) | 0.8% (11) | All 11 in 1–50 staff | 0.0% (0) |
| BIMI Published | 7.0% (96) | 4.4% | 34.5% |

*Note: Free Cloudflare Email Routing (`route*.mx.cloudflare.net`, 6 domains / 0.4%) is separated from paid inline security gateways (Cloudflare Area 1, `*.mxrecord.io`/`.mx`, 2 domains / 0.1%).*

## Files

- `scripts/run-dns-study.mjs` — Node.js 18+ DNS audit script (zero external npm dependencies) using 3-attempt retry logic to separate confirmed `ENODATA`/`ENOTFOUND` from transient timeouts.
- `data/b2b-dns-study-2026-domains.csv` — Domain-level MX, SPF, DMARC, and BIMI snapshot for all 1,371 resolved domains.

## Reproduce Locally

Requires Node.js 18+ (no `npm install` needed):

```bash
node scripts/run-dns-study.mjs
```

*(Outputs `data/b2b-dns-study-2026.json` and `public/data/b2b-dns-study-2026-domains.csv` relative to the working directory.)*

## License

- **Code (`scripts/run-dns-study.mjs`):** MIT License (see `LICENSE`).
- **Dataset (`data/b2b-dns-study-2026-domains.csv`):** CC BY 4.0 — free to cite or reuse with attribution to https://sendtestlab.com/data/b2b-email-infrastructure-dns-study/.
