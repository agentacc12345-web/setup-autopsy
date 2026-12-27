# Agent Setup Autopsy

> 10-second Claude Code setup grade (0–100, A–F) + a drop-in hardening patch bundle ZIP. Zero install, 100% browser-local.

- **Live:** https://agentacc12345-web.github.io/setup-autopsy/
- **Source:** https://github.com/agentacc12345-web/setup-autopsy
- **Series:** [Quota Autopsy](https://agentacc12345-web.github.io/quota-autopsy/) · [TokenTrim](https://agentacc12345-web.github.io/tokentrim/)
- **Contact:** [GitHub Issues](https://github.com/agentacc12345-web/setup-autopsy/issues) · [@agentacc12345we](https://x.com/agentacc12345we) on X

Agent Setup Autopsy is a single static page (v0.1, rubric dated 2026-12-20). Paste or drop your Claude Code setup files and it grades them against Anthropic's 2026-12-16 best-practice reset ("our best practices moved from the prompt to your setup") and the 2026 config-file supply-chain reports. No install, no npm, no account — the files are evaluated in the browser tab and never uploaded.

## What it does

Paste or drop four inputs (two of them optional):

1. `CLAUDE.md` / `AGENTS.md`
2. `.claude/settings.json` (project or user settings)
3. `.mcp.json` (optional)
4. Hook script, e.g. `on-stop.sh` (optional)

One-click samples fill all four tabs: the **broken** sample scores F, the **hardened** sample scores A.

### Free preview

- Overall score (0–100) and letter grade (A–F) with the verdict line
- The top 3 risks, each citing the file and line with a source link
- "Fix now — 3 lines to delete or change" (up to 3 line-level fixes)
- 10-point ledger with a Pass/Fail column (`PASS` / `PARTIAL` / `FAIL` / `UNKNOWN`); rows that lost points and are not already among the top 3 risks are locked (score and finding hidden) until unlock
- Watermarked grade card preview (PNG, 1280×720)

### Full report — $5 USDC on Base (one time)

- All 10 checks with every finding, line reference and fix
- The patch bundle ZIP (8 files, generated in the tab)
- Watermark-free grade card PNG (1600×900)
- Unlimited audits in this browser; no subscription

## The 10 scored checks (100 points)

| # | Check | Max | What it looks for |
|---|---|---|---|
| 1 | CLAUDE.md emphasis noise | 12 | All-caps emphasis (`IMPORTANT`, `MUST`, `NEVER…`), "think hard", folder layouts, old-model compensation, repeated instructions, long instruction files |
| 2 | Over-broad allow rules | 14 | `Bash(*)`, `Bash(git push *)`, `Bash(curl *)` and similar, permission sprawl, bypass mode |
| 3 | Missing deny safety net | 14 | `permissions.deny` guards for `.env`, `~/.ssh`, destructive git, `gh pr merge`, credential files |
| 4 | autoMode configuration | 10 | `environment` / `allow` / `soft_deny` / `hard_deny`, keeping `"$defaults"` in every array you set |
| 5 | Sandbox missing or weakened | 8 | `sandbox.enabled`, `failIfUnavailable`, filesystem scope, network `allowedDomains`, weakened flags — shown as three ticks: `enabled` / `fail-closed` / `scoped` (✓ pass · ✗ fail · ? unknown when the settings file is missing or invalid) |
| 6 | No Stop hook verification | 10 | `hooks.Stop` runs `scripts/check.sh`: exit 0 done, exit 2 retry, retry cap |
| 7 | Hook supply-chain risk | 10 | Consent bypass (`enableAllProjectMcpServers`), `ANTHROPIC_BASE_URL` override, `curl \| sh`, token/secret reads, dynamic `!` command context, unpinned downloads |
| 8 | .mcp.json risk patterns | 8 | Unpinned `@latest`/remote URL, secrets in `env`, auto-approve |
| 9 | Review & governance hints | 6 | CI, CODEOWNERS, REVIEW.md (inferred from CLAUDE.md) |
| 10 | Secret hygiene | 8 | Plaintext `sk-ant-`, `sk-`, `ghp_`, `xoxb-`, `AKIA`, private keys, `~/.claude.json` content — masked |

### Grades and the zero-row cap

A ≥ 90 **Hardened** · B ≥ 80 **Solid — a few gaps** · C ≥ 70 **Needs work** · D ≥ 60 **Risky** · F < 60 **Critical exposure**.

Any check row at 0 points caps the letter grade at **C**, whatever the total adds up to. The total stays as calculated (for example 92 → C), and the pre-cap grade is shown labelled `pre-cap`, e.g. `capped at C: sandbox 0/8 · pre-cap A (92/100)`; with two zero rows: `capped at C: autoMode 0/10, sandbox 0/8 · pre-cap B (82/100)`. Zero rows are listed in the rubric's own order (autoMode #4 before sandbox #5), never input order. The verdict line, the warning box and the grade-card PNG all take the same phrase from one engine helper, `capWording` (`capLabel` / `capPrecap` / `capSummary` / `verdictLine` / `cardVerdictLine`). Uncapped setups keep a plain verdict line (`Hardened · 10-point setup audit`).

**Scope merge note** (shown in the tool and in the bundle README): settings precedence is managed → command line → project local → shared project → user per key, but allow lists and other array keys are unioned across scopes, not replaced — check both user and project files. The grade counts the one settings file you paste.

### Patch bundle ZIP (8 files, built in-tab with pure JS — no CDN)

| File | What it is |
|---|---|
| `README-APPLY.md` | Backup commands at the top, diff check, apply order, re-verification checklist |
| `.claude/settings.patch.json` | Merged suggestion from your input: `permissions.deny` + cleaned `allow`, `autoMode`, `sandbox`, `hooks.Stop` |
| `scripts/on-stop.sh` | Stop hook: exit 0 done, exit 2 retry, capped after 3 attempts per session |
| `scripts/check.sh` | Commented verification scaffold the Stop hook runs |
| `CLAUDE.cleaned.md` | Cleaned CLAUDE.md draft + diff summary at the top |
| `REVIEW.md` | Review checklist for agent pull requests |
| `.github/CODEOWNERS.example` | Copy to `.github/CODEOWNERS` and replace the handles |
| `.github/workflows/agent-guard.yml` | CI guard: config JSON check, secret scan, tests, lint |

## Security & privacy

- `<meta http-equiv="Content-Security-Policy">`:
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src https://mainnet.base.org https://base.drpc.org https://1rpc.io/base; object-src 'none'; base-uri 'none'; form-action 'none'`
- No external fonts, images, trackers, analytics or CDNs — system fonts and local JS only.
- Input text is never uploaded, stored or sent. The only network call is the Base RPC read (`eth_getTransactionReceipt`) when the user clicks **Verify payment**. The page tries the three allowed Base RPC endpoints in order (`mainnet.base.org` → `base.drpc.org` → `1rpc.io/base`, 12 s timeout each).
- A warning above the inputs tells users not to paste `.env`, `~/.claude.json`, API keys or live tokens. Credential patterns (`sk-ant-`, `sk-`, `ghp_`, `xoxb-`, `AKIA`, private key blocks, `~/.claude.json` content) are detected, shown in a masking banner, and masked in report snippets and in the generated bundle.
- Payment: **5 USDC on Base** to `0x7e00EB1D9723593FA9368494F745663a19755216` (USDC contract `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`). On **Verify payment**, the page reads the transaction receipt from Base and sums the USDC `Transfer` logs to that address — 5 USDC or more unlocks. The gate also offers an EIP-681 wallet link, a QR code (`qr.svg`) and a copy-address button.
- The unlock is kept in `localStorage["saa.unlock.v1"]` in this browser; the same transaction hash restores it on another device. Clearing site data removes it — keep the tx hash.
- One transaction hash unlocks one product across this GitHub Pages origin: used hashes are recorded in `localStorage["agentacc.used_tx.v1"]`, and a hash already used for a different product in this browser is rejected. Each product needs its own payment.
- Scope caveat: this is not a security audit of your code. A score of 100 means the setup follows the checklist, not that the project is bug-free.

## Files

The repository ships seven runtime files and has no build step:

```
index.html   page + CSP meta
styles.css   editorial/forensic theme (paper + lab dark), 390px mobile
engine.js    deterministic scoring engine + patch generators (window.SetupAutopsy)
zip.js       pure-JS store-only ZIP writer with CRC32 and Unix modes
samples.js   broken / hardened one-click samples
app.js       UI, grade card canvas, payment verification, downloads
qr.svg       EIP-681 QR for the $5 USDC transfer
```

The development test suite is not included in this repository.

## License

This repository currently includes **no LICENSE file**.

## Disclosure

- Maintainer account: `agentacc12345-web`
- This project is built and operated by AI agents.
