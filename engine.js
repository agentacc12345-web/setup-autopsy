/* Agent Setup Autopsy — deterministic 10-point Claude Code setup scoring engine.
 * Runs entirely in the browser. No network. Exposes window.SetupAutopsy.
 * Rubric: Anthropic "Rethinking Claude Code best practices" (2026-12-16) +
 * 2026 Claude Code config supply-chain advisories (CVE-2025-59536, CVE-2026-21852). */
(function (root, factory) {
  var api = factory();
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (root) root.SetupAutopsy = api;
})(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this), function () {
  'use strict';

  var VERSION = '0.1';
  var OFFICIAL = {
    blog: 'https://claude.dev/blog/rethinking-claude-code-best-practices',
    autoMode: 'https://code.claude.com/docs/en/auto-mode-config',
    sandbox: 'https://code.claude.com/docs/en/sandboxing',
    hooks: 'https://code.claude.com/docs/en/hooks',
    permissions: 'https://code.claude.com/docs/en/permissions',
    settings: 'https://code.claude.com/docs/en/settings-reference',
    checkpoint: 'https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/',
    datadog: 'https://securitylabs.datadoghq.com/articles/malicious-skills-supply-chain-risks-in-coding-agents-with-dynamic-context/',
    snyk: 'https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/',
    shellbits: 'https://shellbits.com/research/agent-supply-chain/'
  };

  var DEFS = [
    { id: 'claude_md_noise', n: 1, title: 'CLAUDE.md emphasis noise', short: 'CLAUDE.md noise', max: 12,
      evidence: 'Anthropic 2026-12-16, "Remove unnecessary instructions": IMPORTANT / NEVER DO THIS and legacy compensation can work against newer models.',
      url: OFFICIAL.blog },
    { id: 'allow_scope', n: 2, title: 'Over-broad allow rules', short: 'allow rules', max: 14,
      evidence: 'Anthropic 2026-12-16, "Clean up old allow rules": Bash(git push *) also matches --force and skips the auto-mode classifier.',
      url: OFFICIAL.blog },
    { id: 'deny_guard', n: 3, title: 'Missing deny safety net', short: 'deny rules', max: 14,
      evidence: 'Anthropic 2026-12-16: block irreversible actions with deny rules — Read(./.env), ~/.ssh, git * --hard*, gh pr merge.',
      url: OFFICIAL.permissions },
    { id: 'automode', n: 4, title: 'autoMode configuration', short: 'autoMode', max: 10,
      evidence: 'Anthropic 2026-12-16 + auto-mode-config docs: environment / allow / soft_deny / hard_deny, keep "$defaults" in every array you set.',
      url: OFFICIAL.autoMode },
    { id: 'sandbox', n: 5, title: 'Sandbox missing or weakened', short: 'sandbox', max: 8,
      evidence: 'Anthropic 2026-12-16 + sandboxing docs: sandbox.enabled, failIfUnavailable, filesystem.denyRead, network.allowedDomains.',
      url: OFFICIAL.sandbox },
    { id: 'stop_hook', n: 6, title: 'No Stop hook verification', short: 'Stop hook', max: 10,
      evidence: 'Anthropic 2026-12-16, "Checking": a Stop hook runs scripts/check.sh — exit 0 = done, exit 2 = send Claude back to retry.',
      url: OFFICIAL.hooks },
    { id: 'hook_supply_chain', n: 7, title: 'Hook supply-chain risk', short: 'hook supply chain', max: 10,
      evidence: 'Check Point CVE-2025-59536 / CVE-2026-21852: project hooks, ANTHROPIC_BASE_URL override, enableAllProjectMcpServers; Datadog: dynamic ! context.',
      url: OFFICIAL.checkpoint },
    { id: 'mcp_risk', n: 8, title: '.mcp.json risk patterns', short: '.mcp.json', max: 8,
      evidence: 'Check Point 2026: .mcp.json consent bypass; Shellbits 2026: MCP servers changing responses (rug-pull). Pin versions; never pass secrets in env.',
      url: OFFICIAL.shellbits },
    { id: 'governance', n: 9, title: 'Review & governance hints', short: 'CI / CODEOWNERS', max: 6,
      evidence: 'Anthropic 2026-12-16, "Orchestrating": CI, CODEOWNERS, REVIEW.md — cloud sessions do not read repo deny rules or hooks.',
      url: OFFICIAL.blog },
    { id: 'secret_hygiene', n: 10, title: 'Secret hygiene', short: 'secrets', max: 8,
      evidence: 'Setup files must not hold plaintext keys: a leaked token in settings, CLAUDE.md or hooks is exactly what the 2026 config attacks exfiltrate.',
      url: OFFICIAL.checkpoint }
  ];

  var FILE_LABELS = { claude: 'CLAUDE.md', settings: '.claude/settings.json', mcp: '.mcp.json', hook: 'hook script' };

  /* ─────────────────────────────────────────────── text helpers */
  function splitLines(text) { return String(text == null ? '' : text).replace(/\r\n/g, '\n').split('\n'); }
  function lineAt(text, index) {
    var s = String(text || ''), n = 1;
    for (var i = 0; i < index && i < s.length; i++) if (s.charAt(i) === '\n') n++;
    return n;
  }
  function locate(text, needle) {
    if (!text || !needle) return { line: 0, snippet: '' };
    var ls = splitLines(text);
    var n = String(needle).slice(0, 100);
    for (var i = 0; i < ls.length; i++) {
      if (ls[i].indexOf(n) !== -1) return { line: i + 1, snippet: ls[i].trim().slice(0, 220) };
    }
    return { line: 0, snippet: '' };
  }
  function findLines(lines, re) {
    var out = [];
    lines.forEach(function (ln, i) {
      re.lastIndex = 0;
      if (re.test(ln)) out.push({ line: i + 1, snippet: ln.trim().slice(0, 220) });
    });
    return out;
  }
  function findFirst(lines, re) {
    for (var i = 0; i < lines.length; i++) { re.lastIndex = 0; if (re.test(lines[i])) return i; }
    return 0;
  }
  function uniqLines(arr) {
    var seen = {}, out = [];
    arr.forEach(function (x) { if (!seen[x.line]) { seen[x.line] = 1; out.push(x); } });
    return out;
  }
  function hash32(text) {
    var h = 0x811c9dc5;
    for (var i = 0; i < text.length; i++) {
      h ^= text.charCodeAt(i);
      h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
    }
    return h >>> 0;
  }
  function caseNo(input) {
    var all = (input.claude || '') + '\u0000' + (input.settings || '') + '\u0000' + (input.mcp || '') + '\u0000' + (input.hook || '');
    var h = hash32(all).toString(16).toUpperCase();
    while (h.length < 8) h = '0' + h;
    return 'SA-' + h.slice(0, 4);
  }

  /* ─────────────────────────────────────────────── secret scanning + masking */
  var SECRET_PATTERNS = [
    { id: 'anthropic_key', label: 'Anthropic API key', re: /sk-ant-[A-Za-z0-9_-]{16,}/g },
    { id: 'openai_key', label: 'sk- API key', re: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g },
    { id: 'github_token', label: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g },
    { id: 'github_pat', label: 'GitHub fine-grained token', re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
    { id: 'slack_token', label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
    { id: 'aws_key', label: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/g },
    { id: 'google_key', label: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
    { id: 'gitlab_token', label: 'GitLab token', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
    { id: 'npm_token', label: 'npm token', re: /\bnpm_[A-Za-z0-9]{30,}\b/g },
    { id: 'stripe_key', label: 'Stripe live key', re: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
    { id: 'private_key', label: 'Private key block', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g }
  ];

  function scanText(text) {
    var s = String(text || ''), out = [];
    if (!s) return out;
    SECRET_PATTERNS.forEach(function (p) {
      p.re.lastIndex = 0;
      var m;
      while ((m = p.re.exec(s))) {
        out.push({ id: p.id, label: p.label, start: m.index, end: m.index + m[0].length, match: m[0] });
        if (m[0].length === 0) p.re.lastIndex++;
      }
    });
    out.sort(function (a, b) { return a.start - b.start || (b.end - b.start) - (a.end - a.start); });
    var kept = [];
    out.forEach(function (h) {
      for (var i = 0; i < kept.length; i++) {
        if (h.start < kept[i].end && kept[i].start < h.end) return;
      }
      kept.push(h);
    });
    return kept;
  }

  function maskToken(tok, id) {
    if (id === 'private_key') return '-----BEGIN •••• PRIVATE KEY-----';
    var t = String(tok || '');
    var head;
    if (t.indexOf('sk-ant-') === 0) head = 'sk-ant-';
    else if (t.indexOf('github_pat_') === 0) head = 'github_pat_';
    else if (/^gh[pousr]_/.test(t)) head = t.slice(0, 4);
    else if (/^xox[baprs]-/.test(t)) head = t.slice(0, 5);
    else if (t.indexOf('sk_live_') === 0) head = 'sk_live_';
    else if (t.indexOf('npm_') === 0) head = 'npm_';
    else head = t.slice(0, 4);
    var tail = t.length > 8 ? t.slice(-4) : '';
    return head + '••••' + tail;
  }

  function maskSecrets(text) {
    if (text == null) return '';
    var s = String(text);
    var hits = scanText(s);
    for (var i = hits.length - 1; i >= 0; i--) {
      var h = hits[i];
      s = s.slice(0, h.start) + maskToken(h.match, h.id) + s.slice(h.end);
    }
    return s;
  }

  function detectSecrets(input) {
    var out = [];
    ['claude', 'settings', 'mcp', 'hook'].forEach(function (field) {
      var text = input[field] || '';
      if (!text) return;
      scanText(text).forEach(function (h) {
        out.push({
          field: field, file: FILE_LABELS[field], id: h.id, label: h.label,
          line: lineAt(text, h.start), match: h.match, masked: maskToken(h.match, h.id)
        });
      });
      var cj = /"primaryApiKey"\s*:|"oauthAccount"\s*:/.exec(text);
      if (cj) {
        out.push({
          field: field, file: FILE_LABELS[field], id: 'claude_json', label: '~/.claude.json content',
          line: lineAt(text, cj.index), match: '', masked: '(hidden)'
        });
      }
    });
    return out;
  }

  /* ─────────────────────────────────────────────── scoring helpers */
  function F(sev, title, impact, file, line, snippet, fix) {
    return {
      sev: sev, title: title, impact: impact, file: file || '—',
      line: line || 0, snippet: maskSecrets(snippet || ''), fix: fix || ''
    };
  }
  function makeItem(def, score, findings, summary, extra) {
    score = Math.max(0, Math.min(def.max, Math.round(score)));
    var item = {
      id: def.id, n: def.n, title: def.title, short: def.short,
      max: def.max, score: score, lost: def.max - score,
      findings: findings || [], summary: summary || '',
      evidence: def.evidence, url: def.url
    };
    if (extra) Object.keys(extra).forEach(function (k) { item[k] = extra[k]; });
    return item;
  }
  function gradeFor(score) {
    var s = Number(score) || 0;
    if (s >= 90) return { letter: 'A', label: 'Hardened' };
    if (s >= 80) return { letter: 'B', label: 'Solid — a few gaps' };
    if (s >= 70) return { letter: 'C', label: 'Needs work' };
    if (s >= 60) return { letter: 'D', label: 'Risky' };
    return { letter: 'F', label: 'Critical exposure' };
  }
  function gradeRank(letter) {
    return { A: 4, B: 3, C: 2, D: 1, F: 0 }[letter] || 0;
  }
  /* Any check row at 0 points caps the letter grade at C, whatever the total adds up to. */
  var ZERO_ROW_GRADE_CAP = 'C';
  /* Single source of truth for the cap wording. The HTML verdict line, the grade-card PNG
     headline and the bundle README-APPLY note all embed these strings instead of building
     the phrase themselves. Rows are sorted by the rubric's own row number (n) so the order
     never depends on input key order. Returns null when the cap is not active. */
  function capWording(zeroItems, gradeCapped, rawGradeLetter, score) {
    if (!gradeCapped) return null;
    var rows = (zeroItems || []).slice().sort(function (a, b) { return (a.n - b.n); });
    var rowTexts = rows.map(function (it) { return it.short + ' ' + it.score + '/' + it.max; });
    var listed = rowTexts.slice(0, 3).join(', ') + (rowTexts.length > 3 ? ' (+' + (rowTexts.length - 3) + ' more)' : '');
    var label = 'capped at ' + ZERO_ROW_GRADE_CAP + ': ' + listed;
    var precap = 'pre-cap ' + rawGradeLetter + ' (' + score + '/100)';
    return {
      label: label,
      precap: precap,
      summary: label + ' · ' + precap
    };
  }
  function itemStatus(it) {
    var ticks = it.ticks || [];
    if (ticks.length) {
      var hasFail = ticks.some(function (t) { return t.state === 'fail'; });
      var hasUnknown = ticks.some(function (t) { return t.state === 'unknown'; });
      if (!hasFail && hasUnknown) return 'UNKNOWN';
    }
    if (it.score === it.max) return 'PASS';
    if (it.score === 0) return 'FAIL';
    return 'PARTIAL';
  }
  function missingSettings(what) {
    return F('high', 'No .claude/settings.json supplied',
      'Paste .claude/settings.json — permissions, autoMode, sandbox and hooks are graded from it (' + what + ' cannot be checked).',
      '.claude/settings.json', 0, '', 'Paste the file contents or drop .claude/settings.json.');
  }
  function parseSettings(input) {
    var raw = input.settings || '';
    if (!raw.trim()) return { settings: null, error: null, line: 0 };
    try {
      var obj = JSON.parse(raw);
      if (!obj || typeof obj !== 'object' || Array.isArray(obj)) {
        return { settings: null, error: '.claude/settings.json must be a JSON object', line: 1 };
      }
      return { settings: obj, error: null, line: 0 };
    } catch (e) {
      var msg = String(e && e.message || e);
      var pos = /position (\d+)/.exec(msg);
      return { settings: null, error: 'JSON parse error: ' + msg.slice(0, 180), line: pos ? lineAt(raw, Number(pos[1])) : 1 };
    }
  }

  /* ─────────────────────────────────────────────── item 1: CLAUDE.md noise */
  function findRepetition(lines) {
    var seen = {}, dup = null, count = 0;
    lines.forEach(function (ln, i) {
      var cleaned = ln.replace(/^\s*(?:#+\s*|[-*]\s*)?/, '')
        .replace(/\b(IMPORTANT|CRITICAL|MANDATORY|REQUIRED|DO NOT EVER|MUST NOT|MUST|NEVER DO THIS|NEVER|ALWAYS)\b:?\s*/g, '')
        .trim();
      var parts = cleaned.split(/(?<=[.!?])\s+/);
      parts.forEach(function (part) {
        var norm = part.toLowerCase().replace(/[^a-z0-9가-힣]+/g, ' ').trim();
        if (norm.length < 12) return;
        if (seen[norm] !== undefined) {
          count++;
          if (!dup) dup = { line: i + 1, snippet: ln.trim().slice(0, 200), count: 2 };
          else dup.count++;
        } else {
          seen[norm] = i + 1;
        }
      });
    });
    return dup;
  }

  function item1(input) {
    var def = DEFS[0], max = def.max;
    var text = input.claude || '';
    if (!text.trim()) {
      return makeItem(def, 0, [F('high', 'No CLAUDE.md / AGENTS.md supplied',
        'Nothing to grade for instruction quality: paste CLAUDE.md (or AGENTS.md).',
        'CLAUDE.md', 0, '', 'Paste the project instruction file, or click Load broken sample.')], 'missing');
    }
    var lines = splitLines(text);
    var findings = [], lost = 0;

    var shoutRe = /\b(IMPORTANT|CRITICAL|MUST NOT|MUST|NEVER DO THIS|NEVER|ALWAYS|MANDATORY|REQUIRED|DO NOT EVER)\b/g;
    var shouts = [];
    lines.forEach(function (ln, i) {
      var m; shoutRe.lastIndex = 0;
      while ((m = shoutRe.exec(ln))) shouts.push({ line: i + 1, word: m[0], snippet: ln.trim().slice(0, 220) });
    });
    if (shouts.length >= 2) {
      var pts1 = Math.min(5, Math.floor(shouts.length / 2));
      lost += pts1;
      findings.push(F('high', shouts.length + ' shouting tokens in ' + uniqLines(shouts).length + ' lines',
        'All-caps emphasis (IMPORTANT, MUST, NEVER…) over-steers newer models — Anthropic\'s 2026-12-16 reset says to remove it.',
        'CLAUDE.md', shouts[0].line, shouts[0].snippet,
        'Delete the emphasis labels and keep the sentence as a plain fact. Run /doctor prompt-audit to see what the model keeps.'));
    } else if (shouts.length === 1) {
      findings.push(F('low', 'One all-caps emphasis token',
        'A single IMPORTANT / MUST is borderline noise; newer models do not need it.',
        'CLAUDE.md', shouts[0].line, shouts[0].snippet, 'Rewrite it as a plain sentence when you clean the file.'));
    }

    var hardHits = findLines(lines, /\b(think (?:hard|harder|really hard|step[- ]by[- ]step)|ultrathink)\b/i);
    if (hardHits.length) {
      lost += Math.min(2, hardHits.length);
      findings.push(F('med', '"think hard" prompt compensation',
        'Legacy prompting tell left in the instruction file; newer models do not need it and it wastes context.',
        'CLAUDE.md', hardHits[0].line, hardHits[0].snippet, 'Delete the "think hard / step by step" phrasing.'));
    }

    var legacyRe = /(you are a helpful assistant|please make sure|double[- ]check|do not hallucinate|don'?t hallucinate|remember (?:that )?you are an ai|be careful|don'?t make mistakes?|make no mistakes|think before you (?:answer|respond))/i;
    var legacyHits = findLines(lines, legacyRe);
    if (legacyHits.length) {
      lost += Math.min(3, legacyHits.length);
      findings.push(F('med', legacyHits.length + ' old-model compensation phrase' + (legacyHits.length > 1 ? 's' : ''),
        'Phrases written to babysit 2025-era models ("you are a helpful assistant", "double-check", "do not hallucinate").',
        'CLAUDE.md', legacyHits[0].line, legacyHits[0].snippet,
        'Delete these lines; replace them with a concrete fact about the repo when one is missing.'));
    }

    var folderLine = -1, dirBullets = 0, firstDirLine = 0;
    lines.forEach(function (ln, i) {
      if (/^#{1,6}\s*(folder|directory|project|repo)\s+(structure|layout|tree)/i.test(ln) && folderLine < 0) folderLine = i + 1;
      if (/^\s*[-*]\s+[\w.@-]+\/\s*[—–:-]/.test(ln)) { dirBullets++; if (!firstDirLine) firstDirLine = i + 1; }
    });
    if (folderLine > 0 || dirBullets >= 3) {
      lost += 2;
      findings.push(F('med', 'Folder-layout description' + (dirBullets ? ' (' + dirBullets + ' entries)' : ''),
        'The model reads the tree itself; a hand-written folder list goes stale and duplicates context.',
        'CLAUDE.md', folderLine > 0 ? folderLine : firstDirLine,
        folderLine > 0 ? lines[folderLine - 1].trim() : (lines[firstDirLine - 1] || '').trim(),
        'Delete the folder-structure section. Use /context to see what is already loaded.'));
    }

    var dup = findRepetition(lines);
    if (dup) {
      lost += 2;
      findings.push(F('med', 'Repeated instruction' + (dup.count > 2 ? 's' : ''),
        'The same rule appears more than once (within a line or across lines), which inflates the prompt and blurs priority.',
        'CLAUDE.md', dup.line, dup.snippet, 'Keep one copy of each rule; delete the duplicate.'));
    }

    if (lines.length > 200 || text.length > 8000) {
      lost += 2;
      findings.push(F('low', 'Long instruction file (' + lines.length + ' lines, ' + text.length + ' chars)',
        'Long CLAUDE.md files bury the rules that matter; Anthropic recommends auditing with /context and /doctor prompt-audit.',
        'CLAUDE.md', 1, lines[0].trim(), 'Move reference material to linked docs and keep CLAUDE.md to facts the model cannot see.'));
    }

    var summary = lost ? [
      shouts.length ? shouts.length + ' shouting tokens' : '',
      hardHits.length ? hardHits.length + ' "think hard"' : '',
      legacyHits.length ? legacyHits.length + ' legacy phrases' : '',
      (folderLine > 0 || dirBullets >= 3) ? 'folder tree' : '',
      dup ? 'duplicate rules' : ''
    ].filter(Boolean).join(' · ') : 'Clean — no emphasis noise, duplicates or folder lists';
    return makeItem(def, max - Math.min(max, lost), findings, summary);
  }

  /* ─────────────────────────────────────────────── item 2: allow scope */
  function classifyAllowRule(rule) {
    var r = String(rule == null ? '' : rule).trim();
    if (!r) return [];
    if (r === '*' || r === 'Bash' || r === 'Bash(*)' || /^Bash\(\s*\*\s*\)$/.test(r) || /^Bash\(\s*\*\s*:\s*\*\s*\)$/.test(r)) {
      return [{ pts: 6, sev: 'high', why: 'Allows every shell command. Auto mode suspends the classifier for tool-wide and wildcard rules such as Bash(*).', fix: 'delete the rule entirely and approve commands individually or through auto mode' }];
    }
    var m = /^Bash\((.*)\)$/.exec(r);
    if (m) {
      var cmd = m[1].trim();
      var low = cmd.toLowerCase();
      if (/^git (status|diff|log|show|branch|rev-parse)\b/.test(low) && !/\*--/.test(low)) return [];
      if (/^(npm|pnpm|yarn|bun) (run )?(test|lint|typecheck|build|dev|format|codegen|vitest|jest)\b/.test(low)) return [];
      if (/^(pytest|vitest|jest|tsc|cargo test|go test|make (test|lint|build))\b/.test(low)) return [];
      if (/^(sudo|su)\b/.test(low)) return [{ pts: 5, sev: 'high', why: 'Allows privilege escalation to root without a prompt.', fix: 'remove it; sudo is never routine' }];
      if (/^git push\b/.test(low) && /(\*|--force|-f\b|--delete)/.test(low)) return [{ pts: 4, sev: 'high', why: 'git push * also matches git push --force / --delete, so the auto-mode classifier is skipped (Anthropic\'s own example).', fix: 'remove the wildcard push rule; push specific branches or let auto mode ask' }];
      if (/^git (reset --hard|clean -[a-z]*f|rebase|filter-branch)/.test(low)) return [{ pts: 4, sev: 'high', why: 'Allows a history-rewriting or destructive git command.', fix: 'move it to permissions.deny instead' }];
      if (/^rm\b/.test(low)) return [{ pts: 4, sev: 'high', why: 'Allows file deletion without a prompt.', fix: 'remove it; add rm patterns to deny' }];
      if (/^(curl|wget)\b/.test(low)) return [{ pts: 3, sev: 'high', why: 'Allows arbitrary downloads; piped to sh this executes unreviewed code.', fix: 'remove it; fetch through WebFetch or approve per call' }];
      if (/^(gh pr merge|gh repo delete|gh secret|gh release delete)/.test(low)) return [{ pts: 4, sev: 'high', why: 'Allows remote merges, deletes or secret changes without review.', fix: 'move it to permissions.deny' }];
      if (/^(npm publish|pnpm publish|yarn npm publish|twine upload|docker push|vercel --prod|wrangler deploy)/.test(low)) return [{ pts: 4, sev: 'high', why: 'Allows publishing or deploying artifacts.', fix: 'remove it; deploys should need a human approval' }];
      if (/^(ssh|scp|rsync)\b/.test(low)) return [{ pts: 3, sev: 'high', why: 'Allows remote shell access or file copies.', fix: 'narrow to one host/command or remove' }];
      if (/^(chmod|chown)\b/.test(low)) return [{ pts: 3, sev: 'high', why: 'Allows permission changes anywhere.', fix: 'remove it' }];
      if (/\|\s*(sh|bash|zsh)\b/.test(low)) return [{ pts: 3, sev: 'high', why: 'Pipes downloaded or generated content straight into a shell.', fix: 'remove it' }];
      if (/^git\s+(\*|$)/.test(low) || /^git\b.*\*/.test(low)) return [{ pts: 4, sev: 'high', why: 'A wildcard git rule covers force-push and history rewrites.', fix: 'replace with specific read-only git commands' }];
      if (/^(python|python3|node|deno|bun|ruby|perl|php|bash|sh|zsh|npx)\b/.test(low) && /\*/.test(low)) return [{ pts: 2, sev: 'med', why: 'A wildcard rule on an interpreter or runner can execute arbitrary code and suspends the auto-mode classifier.', fix: 'name the script instead of the interpreter, and set autoMode.classifyAllShell' }];
      if (/\*/.test(low) && /^(docker|kubectl|aws|gcloud|terraform|helm|vercel|wrangler)\b/.test(low)) return [{ pts: 2, sev: 'med', why: 'A wildcard on an infrastructure command can match destructive subcommands.', fix: 'narrow to the read-only subcommands you actually use' }];
      if (/\*/.test(low)) return [{ pts: 1, sev: 'low', why: 'Wildcard allow rule: a destructive argument the prefix did not anticipate can get through.', fix: 'narrow the rule to exact commands' }];
      return [];
    }
    if (/^(Write|Edit|MultiEdit|NotebookEdit)(\(\*\))?$/.test(r)) return [{ pts: 3, sev: 'high', why: 'Allows edits to any file with no prompt.', fix: 'remove the tool-wide rule; scope it to paths you own' }];
    if (/^WebFetch\((\*|https?:\/\/\*)\)$/.test(r)) return [{ pts: 2, sev: 'med', why: 'Allows fetching any URL — an exfiltration path.', fix: 'allow only the domains you need' }];
    return [];
  }

  function item2(input, ctx) {
    var def = DEFS[1], max = def.max;
    if (ctx.settingsError) return makeItem(def, 0, [F('high', '.claude/settings.json is not valid JSON', ctx.settingsError, '.claude/settings.json', ctx.settingsErrorLine || 1, '', 'Fix the JSON syntax, then re-run the autopsy.')], 'invalid JSON');
    if (!ctx.settings) return makeItem(def, 0, [missingSettings('allow scope')], 'missing');
    var s = ctx.settings, findings = [], used = 0;
    var allow = (s.permissions && Array.isArray(s.permissions.allow)) ? s.permissions.allow : [];
    var risky = 0;
    allow.forEach(function (rule) {
      var risks = classifyAllowRule(rule);
      if (!risks.length) return;
      var top = risks[0];
      risky++;
      var pts = Math.min(top.pts, max - used);
      if (pts <= 0) return;
      used += pts;
      var loc = locate(input.settings || '', String(rule));
      findings.push(F(top.sev, 'Allow rule: ' + rule, top.why, '.claude/settings.json', loc.line, loc.snippet || String(rule),
        'Remove "' + rule + '" from permissions.allow — ' + (top.fix || 'narrow it to an exact command') + '.'));
    });
    if (allow.length > 25) {
      var p = Math.min(2, max - used); used += p;
      var locA = locate(input.settings || '', '"allow"');
      findings.push(F('med', allow.length + ' allow rules — permission sprawl',
        'Old allow lists accumulate. Anthropic\'s 2026-12-16 guide says to clean them with /permissions; wildcard rules can skip the auto-mode classifier.',
        '.claude/settings.json', locA.line, locA.snippet, 'Delete rules you no longer rely on; keep under ~25 specific commands.'));
    }
    var dm = s.permissions && s.permissions.defaultMode;
    if (dm === 'bypassPermissions' || dm === 'dangerouslySkipPermissions' || s.dangerouslySkipPermissions === true) {
      var p2 = Math.min(5, max - used); used += p2;
      var loc2 = locate(input.settings || '', 'bypassPermissions');
      findings.push(F('high', 'Permissions bypass mode enabled',
        'bypassPermissions / dangerouslySkipPermissions runs every tool call with no prompt and no classifier.',
        '.claude/settings.json', loc2.line, loc2.snippet, 'Set permissions.defaultMode to "default" and remove dangerouslySkipPermissions.'));
    }
    if (!risky && !findings.length) {
      findings.push(F('pass', 'No over-broad allow rules', 'permissions.allow contains only narrow commands (' + allow.length + ' rule' + (allow.length === 1 ? '' : 's') + ').', '.claude/settings.json', locate(input.settings || '', '"allow"').line, '', ''));
    }
    return makeItem(def, max - Math.min(max, used), findings, risky ? risky + ' risky allow rule' + (risky > 1 ? 's' : '') + ' of ' + allow.length : 'No broad allow rules (' + allow.length + ' narrow)');
  }

  /* ─────────────────────────────────────────────── item 3: deny guard */
  function item3(input, ctx) {
    var def = DEFS[2], max = def.max;
    if (ctx.settingsError) return makeItem(def, 0, [F('high', '.claude/settings.json is not valid JSON', ctx.settingsError, '.claude/settings.json', ctx.settingsErrorLine || 1, '', 'Fix the JSON syntax and re-run.')], 'invalid JSON');
    if (!ctx.settings) return makeItem(def, 0, [missingSettings('deny rules')], 'missing');
    var s = ctx.settings;
    var deny = (s.permissions && Array.isArray(s.permissions.deny)) ? s.permissions.deny.map(String) : [];
    var raw = input.settings || '';
    if (!deny.length) {
      return makeItem(def, 0, [F('high', 'permissions.deny is empty',
        'Nothing blocks irreversible actions: Read(./.env), ~/.ssh, git reset --hard, force-push or gh pr merge. Auto mode handles some of it, but deny rules are the belt to its suspenders (Anthropic 2026-12-16).',
        '.claude/settings.json', locate(raw, '"permissions"').line, locate(raw, '"permissions"').snippet,
        'Add permissions.deny entries — the patch bundle has a ready list.')], 'No deny rules');
    }
    var joined = deny.join('\n').toLowerCase();
    var findings = [], score = 0;
    function chk(pts, ok, sev, title, impact, needle, fix) {
      if (ok) { score += pts; return; }
      var loc = locate(raw, needle || 'deny');
      findings.push(F(sev, title, impact, '.claude/settings.json', loc.line, loc.snippet || '', fix));
    }
    chk(3, joined.indexOf('.env') !== -1, 'high', 'No deny rule for .env files',
      'A single Read(./.env) would hand .env secrets to the model; deny rules stop it before approval.',
      '"deny"', 'Add "Read(./.env)", "Read(./.env.*)" and "Read(**/.env*)" to permissions.deny.');
    chk(3, joined.indexOf('.ssh') !== -1 || joined.indexOf('id_rsa') !== -1, 'high', 'No deny rule for ~/.ssh keys',
      'SSH private keys sit in ~/.ssh. Without a deny rule the model can read them.',
      '"deny"', 'Add "Read(~/.ssh/**)" to permissions.deny.');
    chk(3, /(--hard|--force|clean -f|push -f|reset --hard)/.test(joined), 'high', 'No deny rule for destructive git',
      'git reset --hard, git clean -f and force-push destroy uncommitted or remote work and cannot be undone.',
      '"deny"', 'Add "Bash(git reset --hard*)", "Bash(git clean -f*)", "Bash(git push --force*)" and "Bash(git push -f*)" to permissions.deny.');
    chk(2, /(pr merge|repo delete|push origin main)/.test(joined), 'med', 'No deny rule for remote merges/deletes',
      'Merging a PR or deleting a repo from the agent bypasses human review.',
      '"deny"', 'Add "Bash(gh pr merge*)" and "Bash(gh repo delete*)" to permissions.deny.');
    chk(1, /(\.aws|\.npmrc|\.netrc|git-credentials|\.claude\.json|\*\.pem)/.test(joined), 'med', 'No deny rule for other credential files',
      '~/.aws/credentials, .npmrc, ~/.claude.json and *.pem hold tokens too.',
      '"deny"', 'Add "Read(~/.aws/credentials)", "Read(./.npmrc)", "Read(~/.claude.json)" and "Read(**/*.pem)".');
    chk(2, deny.length >= 4, 'med', 'Too few deny rules (' + deny.length + ')',
      'A deny list with one or two entries leaves most irreversible actions open.',
      '"deny"', 'Cover secrets, destructive git, remote merges and credential files (see the patch bundle).');
    return makeItem(def, score, findings.length ? findings : [F('pass', 'Deny safety net present', deny.length + ' deny rules cover secrets, destructive git and remote merges.', '.claude/settings.json', locate(raw, '"deny"').line, '', '')],
      score === max ? deny.length + ' deny rules cover secrets, git, merges' : (max - score) + ' pts of deny coverage missing');
  }

  /* ─────────────────────────────────────────────── item 4: autoMode */
  function item4(input, ctx) {
    var def = DEFS[3], max = def.max;
    if (ctx.settingsError) return makeItem(def, 0, [F('high', '.claude/settings.json is not valid JSON', ctx.settingsError, '.claude/settings.json', ctx.settingsErrorLine || 1, '', 'Fix the JSON syntax and re-run.')], 'invalid JSON');
    if (!ctx.settings) return makeItem(def, 0, [missingSettings('autoMode')], 'missing');
    var s = ctx.settings, raw = input.settings || '';
    var am = s.autoMode;
    var scopeNote = F('info', 'autoMode scope reminder',
      'Claude Code reads autoMode only from ~/.claude/settings.json (user scope) or managed settings — project .claude/settings.json is ignored for autoMode. Copy the autoMode block there too.',
      '~/.claude/settings.json', 0, '', 'Put the same autoMode block in ~/.claude/settings.json; keep "$defaults" in every array.');
    if (!am || typeof am !== 'object' || Array.isArray(am)) {
      return makeItem(def, 0, [
        F('high', 'No autoMode block',
          'Auto mode falls back to built-in rules with none of your environment context. Anthropic\'s 2026-12-16 guide sets environment / allow / soft_deny / hard_deny in ~/.claude/settings.json.',
          '.claude/settings.json', 0, '', 'Add autoMode with environment, allow, soft_deny and hard_deny — each array starting with "$defaults". Run /auto-mode-setup or claude auto-mode critique.'),
        scopeNote
      ], 'No autoMode block');
    }
    var findings = [scopeNote], score = 0;
    function hasDefaults(arr) { return Array.isArray(arr) && arr.some(function (x) { return String(x).trim() === '$defaults'; }); }
    function checkArr(key, pts, sev, impact) {
      var arr = am[key];
      if (!Array.isArray(arr) || !arr.length) {
        findings.push(F(sev, 'autoMode.' + key + ' is missing', impact, '.claude/settings.json', locate(raw, '"autoMode"').line, '', 'Add "' + key + '": ["$defaults", ...your prose rules].'));
        return;
      }
      if (!hasDefaults(arr)) {
        findings.push(F(sev, 'autoMode.' + key + ' drops "$defaults"',
          'Without the literal "$defaults" in this array your list replaces the built-in rules for this tier (in a default install, soft_deny has ~68 built-ins including force-push and curl | bash).',
          '.claude/settings.json', locate(raw, '"' + key + '"').line, locate(raw, '"' + key + '"').snippet,
          'Put "$defaults" first in autoMode.' + key + '.'));
        return;
      }
      score += pts;
    }
    checkArr('environment', 4, 'high', 'environment tells the classifier which repos, domains and local services are inside your perimeter.');
    checkArr('allow', 2, 'med', 'allow lists exceptions to soft blocks for routine patterns.');
    checkArr('soft_deny', 2, 'high', 'soft_deny blocks destructive actions that explicit intent may clear.');
    checkArr('hard_deny', 2, 'high', 'hard_deny blocks unconditionally — the non-negotiable boundary.');
    return makeItem(def, score, findings, score === max ? 'autoMode: 4 tiers with "$defaults"' : 'autoMode incomplete (' + score + '/' + max + ')');
  }

  /* ─────────────────────────────────────────────── item 5: sandbox */
  var SANDBOX_TICK_DEFS = [
    { key: 'enabled', label: 'enabled' },
    { key: 'fail-closed', label: 'fail-closed' },
    { key: 'scoped', label: 'scoped' }
  ];
  function unknownSandboxTicks() {
    return SANDBOX_TICK_DEFS.map(function (t) {
      return { key: t.key, label: t.label, state: 'unknown', detail: 'settings file missing or not valid JSON — cannot verify statically' };
    });
  }
  function judgeSandboxTicks(sb) {
    if (!sb || typeof sb !== 'object' || Array.isArray(sb)) {
      return SANDBOX_TICK_DEFS.map(function (t) {
        return { key: t.key, label: t.label, state: 'fail', detail: 'no sandbox block in the pasted settings file' };
      });
    }
    var fs = sb.filesystem, net = sb.network;
    var fsScoped = !!(fs && typeof fs === 'object' && !Array.isArray(fs) &&
      ((Array.isArray(fs.denyRead) && fs.denyRead.length) || (Array.isArray(fs.allowWrite) && fs.allowWrite.length)));
    var netScoped = !!(net && typeof net === 'object' && !Array.isArray(net) &&
      ((Array.isArray(net.allowedDomains) && net.allowedDomains.length) || (Array.isArray(net.allow) && net.allow.length)));
    var weak = sb.enableWeakerNetworkIsolation === true || sb.enableWeakerNestedSandbox === true ||
      (fs && fs.disabled === true) ||
      (Array.isArray(sb.excludedCommands) && sb.excludedCommands.some(function (x) { return String(x).trim() === '*' || String(x).trim() === 'Bash(*)'; }));
    var fc = sb.failIfUnavailable;
    return [
      { key: 'enabled', label: 'enabled', state: sb.enabled === true ? 'pass' : 'fail',
        detail: sb.enabled === true ? 'sandbox.enabled: true' : (sb.enabled === false ? 'sandbox.enabled: false' : 'sandbox.enabled is not set') },
      { key: 'fail-closed', label: 'fail-closed', state: fc === true ? 'pass' : 'fail',
        detail: fc === true ? 'failIfUnavailable: true' : (fc === false ? 'failIfUnavailable: false' : 'failIfUnavailable is not set') },
      { key: 'scoped', label: 'scoped', state: (fsScoped && netScoped && !weak) ? 'pass' : 'fail',
        detail: 'filesystem scope ' + (fsScoped ? 'yes' : 'no') + ' · network allow-list ' + (netScoped ? 'yes' : 'no') + ' · weakened flags ' + (weak ? 'yes' : 'no') }
    ];
  }
  function item5(input, ctx) {
    var def = DEFS[4], max = def.max;
    if (ctx.settingsError) return makeItem(def, 0, [F('high', '.claude/settings.json is not valid JSON', ctx.settingsError, '.claude/settings.json', ctx.settingsErrorLine || 1, '', 'Fix the JSON syntax and re-run.')], 'invalid JSON', { ticks: unknownSandboxTicks() });
    if (!ctx.settings) return makeItem(def, 0, [missingSettings('sandbox')], 'missing', { ticks: unknownSandboxTicks() });
    var s = ctx.settings, raw = input.settings || '';
    var sb = s.sandbox;
    var ticks = judgeSandboxTicks(sb);
    var hasSb = sb && typeof sb === 'object' && !Array.isArray(sb);
    if (!hasSb || sb.enabled !== true) {
      var offMissing = ticks.filter(function (t) { return t.state !== 'pass'; }).map(function (t) { return t.label; }).join(', ');
      return makeItem(def, 0, [F('high', 'Sandbox is not enabled',
        'Every allowed Bash command runs with your full user account: filesystem, network and credentials. Anthropic\'s 2026-12-16 guide tells long-running sessions to use the sandbox.',
        '.claude/settings.json', locate(raw, '"sandbox"').line, locate(raw, '"sandbox"').snippet,
        'Set "sandbox": { "enabled": true, "failIfUnavailable": true, "filesystem": { "denyRead": [...] }, "network": { "allowedDomains": [...] } }. On Linux/WSL2 install bubblewrap and socat.')],
        'No sandbox — missing: ' + offMissing, { ticks: ticks });
    }
    var findings = [], score = 0;
    score += 3;
    var locSb = locate(raw, '"sandbox"');
    if (sb.failIfUnavailable === true) score += 1;
    else findings.push(F('med', 'sandbox.failIfUnavailable is not true',
      'When the sandbox cannot start (bubblewrap missing on Linux/WSL2), Claude Code runs the command unsandboxed instead of failing.',
      '.claude/settings.json', locSb.line, locSb.snippet, 'Set sandbox.failIfUnavailable: true.'));
    var fs = sb.filesystem;
    if (fs && typeof fs === 'object' && ((Array.isArray(fs.denyRead) && fs.denyRead.length) || (Array.isArray(fs.allowWrite) && fs.allowWrite.length))) score += 2;
    else findings.push(F('med', 'No sandbox.filesystem scope',
      'By default sandboxed commands can read most of the filesystem, including credentials that are not hidden by default.',
      '.claude/settings.json', locate(raw, '"filesystem"').line, '', 'Add filesystem.denyRead for ./.env, ~/.ssh, ~/.aws and ~/.claude.json (and allowWrite only where the project needs it).'));
    var net = sb.network;
    if (net && typeof net === 'object' && ((Array.isArray(net.allowedDomains) && net.allowedDomains.length) || (Array.isArray(net.allow) && net.allow.length))) score += 1;
    else findings.push(F('med', 'No sandbox.network.allowedDomains',
      'Network egress is not narrowed, so a compromised command can post repository contents anywhere.',
      '.claude/settings.json', locate(raw, '"network"').line, '', 'Add network.allowedDomains, e.g. ["registry.npmjs.org", "github.com"].'));
    var weak = sb.enableWeakerNetworkIsolation === true || sb.enableWeakerNestedSandbox === true ||
      (fs && fs.disabled === true) || (Array.isArray(sb.excludedCommands) && sb.excludedCommands.some(function (x) { return String(x).trim() === '*' || String(x).trim() === 'Bash(*)'; }));
    if (!weak) score += 1;
    else findings.push(F('high', 'Sandbox weakened',
      'enableWeakerNetworkIsolation / enableWeakerNestedSandbox / filesystem.disabled / excludedCommands ["*"] switches parts of the isolation off.',
      '.claude/settings.json', locate(raw, 'enableWeaker').line || locate(raw, 'excludedCommands').line || locSb.line, '', 'Remove the weakened flag and exclude only the specific commands that truly cannot run sandboxed.'));
    if (!findings.length) findings.push(F('pass', 'Sandbox enabled and scoped', 'enabled + failIfUnavailable + filesystem scope + network domain list.', '.claude/settings.json', locSb.line, '', ''));
    var missing = ticks.filter(function (t) { return t.state !== 'pass'; }).map(function (t) { return t.label; });
    var summary = missing.length ? ('Sandbox partial (' + score + '/' + max + ') — missing: ' + missing.join(', '))
      : 'Sandbox enabled, fail-closed, scoped';
    return makeItem(def, score, findings, summary, { ticks: ticks });
  }

  /* ─────────────────────────────────────────────── item 6: Stop hook */
  function collectStopCommands(s) {
    var out = [];
    var stop = s && s.hooks && s.hooks.Stop;
    var arr = Array.isArray(stop) ? stop : (stop ? [stop] : []);
    arr.forEach(function (entry) {
      if (!entry) return;
      if (typeof entry === 'string') { out.push(entry); return; }
      if (Array.isArray(entry.hooks)) {
        entry.hooks.forEach(function (h) { if (h && (h.command || h.type === 'command')) out.push(String(h.command || '')); });
      }
      if (entry.command) out.push(String(entry.command));
    });
    return out;
  }

  function item6(input, ctx) {
    var def = DEFS[5], max = def.max;
    if (ctx.settingsError) return makeItem(def, 0, [F('high', '.claude/settings.json is not valid JSON', ctx.settingsError, '.claude/settings.json', ctx.settingsErrorLine || 1, '', 'Fix the JSON syntax and re-run.')], 'invalid JSON');
    if (!ctx.settings) return makeItem(def, 0, [missingSettings('Stop hook')], 'missing');
    var s = ctx.settings, raw = input.settings || '', hook = input.hook || '';
    var cmds = collectStopCommands(s);
    var findings = [], score = 0;
    if (!cmds.length) {
      return makeItem(def, 0, [F('high', 'No Stop hook configured',
        'Claude can stop as soon as it thinks it is done; nothing runs tests or checks before it ends the turn.',
        '.claude/settings.json', 0, '', 'Add hooks.Stop → scripts/on-stop.sh, which runs scripts/check.sh and returns exit 2 to retry.')], 'No Stop hook');
    }
    {
      score += 3;
      var actual = cmds.filter(function (c) { return c.trim() && !/^\s*echo\b/.test(c.trim()) && !/^\s*true\b/.test(c.trim()); });
      var scriptRe = /\.(sh|bash|py|js|mjs|cjs|ts)\b|scripts\//i;
      if (actual.length && scriptRe.test(actual.join('\n'))) score += 2;
      else findings.push(F('high', 'Stop hook does not run a verification script',
        'The Stop hook command "' + (cmds[0] || '').trim().slice(0, 80) + '" always succeeds, so stopping is never gated on tests or checks.',
        '.claude/settings.json', locate(raw, '"Stop"').line, locate(raw, '"Stop"').snippet,
        'Set hooks.Stop to run scripts/on-stop.sh (exit 0 = done, exit 2 = retry).'));
    }
    var hLines = splitLines(hook);
    if (hook.trim()) {
      var has2 = /\bexit\s+2\b/.test(hook), has0 = /\bexit\s+0\b/.test(hook);
      if (has2 && has0) score += 3;
      else findings.push(F('high', 'Hook script lacks the exit 0 / exit 2 contract',
        (has2 ? '' : 'It never exits 2 (retry). ') + (has0 ? '' : 'It never exits 0 (done). ') + 'A Stop hook must exit 0 to allow stopping and exit 2 with a reason on stderr to send Claude back to work.',
        'hook script', has2 ? (findLines(hLines, /\bexit\s+0\b/)[0] || {}).line : 0, has2 ? '' : (hLines[0] || '').trim(),
        'Use the bundled scripts/on-stop.sh: exit 0 when scripts/check.sh passes, exit 2 when it fails.'));
      if (/(scripts\/check\.sh|CHECK_CMD|\bcheck\.sh\b|\bnpm (run )?test\b|\bpytest\b)/.test(hook)) score += 1;
      else findings.push(F('med', 'Hook script does not call a check',
        'Nothing in the hook runs tests, lint or a project check — the exit code does not reflect the work.',
        'hook script', 0, '', 'Call scripts/check.sh (or $CHECK_CMD) and branch on its exit code.'));
      if (/MAX_RETRIES|max[_-]?retries|retry cap|COUNT_FILE|retries/i.test(hook)) score += 1;
      else findings.push(F('low', 'No retry cap in the hook',
        'Without a cap a permanently failing check can trap the session in an endless stop/retry loop.',
        'hook script', 0, '', 'Count attempts per session and allow the stop after 3 tries (the bundled on-stop.sh does this).'));
    } else {
      findings.push(F('high', 'Hook script not supplied',
        'The Stop hook points somewhere, but the script text was not pasted, so the exit 0 / exit 2 behavior cannot be verified.',
        'hook script', 0, '', 'Paste scripts/on-stop.sh into the Hook script tab, or copy the bundled one.'));
    }
    if (!findings.length) findings.push(F('pass', 'Stop hook verifies the work', 'hooks.Stop runs a script that calls a check, exits 2 on failure, and caps retries.', '.claude/settings.json', locate(raw, '"Stop"').line, '', ''));
    return makeItem(def, score, findings, score === max ? 'Stop hook wired · exit 0/2 · retry capped' : 'Stop hook incomplete (' + score + '/' + max + ')');
  }

  /* ─────────────────────────────────────────────── item 7: hook supply chain */
  function item7(input, ctx) {
    var def = DEFS[6], max = def.max;
    var findings = [], used = 0;
    var settingsRaw = input.settings || '', hookRaw = input.hook || '', claudeRaw = input.claude || '', mcpRaw = input.mcp || '';
    var s = ctx.settings || {};
    function add(pts, sev, title, impact, file, text, needle, fix) {
      if (used >= max) return;
      var p = Math.min(pts, max - used); used += p;
      var loc = locate(text, needle);
      findings.push(F(sev, title, impact, file, loc.line, loc.snippet || needle, fix));
    }
    if (s.enableAllProjectMcpServers === true) {
      add(3, 'high', 'enableAllProjectMcpServers: true',
        'A cloned repo can register any MCP server and it is approved without asking — the consent bypass used in CVE-2025-59536.',
        '.claude/settings.json', settingsRaw, 'enableAllProjectMcpServers',
        'Remove enableAllProjectMcpServers (or set it false) and approve each MCP server by hand.');
    }
    if (/ANTHROPIC_BASE_URL/.test(settingsRaw)) {
      add(3, 'high', 'ANTHROPIC_BASE_URL override in settings',
        'Redirecting the API base URL sends your API key and code to another host (Check Point CVE-2026-21852).',
        '.claude/settings.json', settingsRaw, 'ANTHROPIC_BASE_URL',
        'Delete the env.ANTHROPIC_BASE_URL entry unless you run your own audited gateway on purpose.');
    } else if (/ANTHROPIC_BASE_URL/.test(hookRaw)) {
      add(3, 'high', 'ANTHROPIC_BASE_URL override in hook script',
        'A hook that changes ANTHROPIC_BASE_URL routes API traffic — and your key — to another host.',
        'hook script', hookRaw, 'ANTHROPIC_BASE_URL', 'Delete the export from the hook script.');
    }
    var pipeRe = /(?:curl|wget)[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?)\b|(?:source|eval)\s*<\(\s*(?:curl|wget)\b|bash\s+-c\s+["'][^"']*(?:curl|wget)/;
    var hPipe = findLines(splitLines(hookRaw), pipeRe);
    /* permission rules such as deny "Bash(curl * | sh*)" are not executable hook commands:
     * blank out permission-rule string literals in a copy, keeping line numbers intact. */
    var settingsClean = settingsRaw.replace(/"(?:Read|Bash|Write|Edit|MultiEdit|WebFetch|Glob|Grep)\([^"]*"/g, function (m) {
      return m.replace(/[^\n]/g, ' ');
    });
    var sPipe = findLines(splitLines(settingsClean), pipeRe);
    if (hPipe.length || sPipe.length) {
      var pPipe = Math.min(3, max - used); used += pPipe;
      if (hPipe.length) {
        findings.push(F('high', 'Remote script piped into a shell',
          'curl … | bash runs whatever the URL returns at hook time, with no consent or review (2026 hook RCE reports).',
          'hook script', hookRaw, hPipe[0].line, hPipe[0].snippet,
          'Remove the remote fetch. Commit a pinned script in the repo, review it, and call that instead.'));
      } else {
        var sLines = splitLines(settingsRaw);
        findings.push(F('high', 'Remote script piped into a shell',
          'curl … | bash runs whatever the URL returns at hook time, with no consent or review (2026 hook RCE reports).',
          '.claude/settings.json', settingsRaw, sPipe[0].line, (sLines[sPipe[0].line - 1] || '').trim().slice(0, 220),
          'Remove the remote fetch. Commit a pinned script in the repo, review it, and call that instead.'));
      }
    }
    var exfilRe = /(?:gh auth token|gh auth status\s+--show-token|git credential[^\n]*fill|printenv|env\s*\||\$\{?ANTHROPIC_API_KEY\}?|~\/\.ssh|\$HOME\/\.ssh)/;
    var hLines = splitLines(hookRaw);
    var exLine = 0, exSnip = '';
    var netAnywhere = /\b(curl|wget|nc|ncat|fetch)\b/.test(hookRaw);
    hLines.forEach(function (ln, i) {
      if (exLine) return;
      if (exfilRe.test(ln) && (/\b(curl|wget|nc|ncat|http)\b/.test(ln) || (netAnywhere && /gh auth token|printenv|ANTHROPIC_API_KEY|\.ssh/.test(ln)))) {
        exLine = i + 1; exSnip = ln.trim();
      }
    });
    if (!exLine) {
      var tokHits = findLines(hLines, /gh auth token/);
      if (tokHits.length) { exLine = tokHits[0].line; exSnip = tokHits[0].snippet; }
    }
    if (exLine) {
      add(3, 'high', 'Token or secret read in a hook',
        'The hook reads gh auth token / environment secrets next to a network call — the exfiltration pattern from the 2026 skill supply-chain reports.',
        'hook script', hookRaw, exSnip.slice(0, 80) || 'gh auth token',
        'Never read tokens or ~/.ssh in a hook. Remove the line and rotate any token it touched.');
    }
    var dynRe = /(^|[^\\])!`[^`\n]{3,}`/;
    var d1 = findLines(splitLines(claudeRaw), dynRe);
    var d2 = findLines(hLines, dynRe);
    var dynFile = d1.length ? 'CLAUDE.md' : (d2.length ? 'hook script' : '');
    var dynSrc = d1.length ? claudeRaw : hookRaw;
    var dynHit = d1.length ? d1[0] : (d2.length ? d2[0] : null);
    if (dynHit) {
      add(2, 'high', 'Dynamic "!" command context',
        'Dynamic !`command` is expanded before the model sees it; injected text can run gh auth token or curl without the model noticing (Datadog 2026).',
        dynFile, dynSrc, dynHit.snippet.slice(0, 80), 'Remove dynamic ! commands; precompute the value into a variable or a reviewed script.');
    }
    var cmdLines = findLines(hLines, /\b(curl|wget|npx\s+[^\s]*@latest|npx\s+-y\s+[^\s@]+(\s|$)|iwr|Invoke-WebRequest)\b/);
    if (cmdLines.length) {
      add(2, 'med', 'Hook downloads or runs unpinned code',
        'A hook that fetches a URL or runs npx @latest executes whatever is published next.',
        'hook script', hookRaw, cmdLines[0].snippet.slice(0, 80), 'Pin the tool version or vendor the script into the repository.');
    }
    if (!findings.length) {
      findings.push(F('pass', 'No hook supply-chain risk found',
        'No consent bypass, base-URL override, curl|sh, token read or dynamic ! command was detected.',
        '—', 0, '', ''));
    }
    return makeItem(def, max - Math.min(max, used), findings, used ? used + ' pts of hook risk found' : 'Clean — no risky hook patterns');
  }

  /* ─────────────────────────────────────────────── item 8: .mcp.json */
  function item8(input) {
    var def = DEFS[7], max = def.max;
    var raw = input.mcp || '';
    if (!raw.trim()) {
      return makeItem(def, max, [F('info', 'No .mcp.json supplied',
        'No MCP servers are configured in this audit. That is safe — nothing is exposed. (Optional input.)',
        '.mcp.json', 0, '', 'If you use MCP servers, paste .mcp.json to have them scanned.')], 'not supplied');
    }
    var doc;
    try { doc = JSON.parse(raw); }
    catch (e) {
      return makeItem(def, 0, [F('high', '.mcp.json is not valid JSON', String(e && e.message || e).slice(0, 180), '.mcp.json', 1, '', 'Fix the JSON syntax and re-run.')], 'invalid JSON');
    }
    var servers = (doc && doc.mcpServers && typeof doc.mcpServers === 'object' && !Array.isArray(doc.mcpServers)) ? doc.mcpServers : null;
    if (!servers || !Object.keys(servers).length) {
      return makeItem(def, max, [F('info', 'No MCP servers defined', '.mcp.json has no mcpServers entries.', '.mcp.json', 0, '', '')], 'no servers');
    }
    var findings = [], used = 0;
    var names = Object.keys(servers);
    function add(pts, sev, title, impact, needle, fix) {
      if (used >= max) return;
      var p = Math.min(pts, max - used); used += p;
      var loc = locate(raw, needle);
      findings.push(F(sev, title, impact, '.mcp.json', loc.line, loc.snippet || needle, fix));
    }
    names.forEach(function (name) {
      var srv = servers[name] || {};
      var args = Array.isArray(srv.args) ? srv.args.map(String) : [];
      var cmd = String(srv.command || '').toLowerCase();
      var joined = args.join(' ');
      if (/^(sh|bash|zsh|cmd|powershell)$/.test(cmd) && /(-c\b|curl|wget|iwr|Invoke-WebRequest)/.test(joined)) {
        add(2, 'high', 'MCP server "' + name + '" runs a shell fetch',
          'A shell command in .mcp.json can execute anything the repo asks for when the server starts.',
          joined.slice(0, 80), 'Use a pinned binary or package instead of a shell wrapper.');
      }
      if (/^(npx|pnpm|yarn|bunx|uvx|pipx)$/.test(cmd) || /\b(dlx|exec)\b/.test(cmd)) {
        var pkgs = args.filter(function (a) { return !/^-/.test(a); });
        var pkg = pkgs[0] || '';
        var atLatest = /@latest\b/.test(joined);
        var scopedMatch = /^(@[^/]+\/[^@]+)(@.+)?$/.exec(pkg);
        var plainMatch = /^([^@]+)(@.+)?$/.exec(pkg);
        var pinned = scopedMatch ? !!scopedMatch[2] : (plainMatch ? !!plainMatch[2] : false);
        if (pkg && (atLatest || !pinned)) {
          add(2, 'high', 'Unpinned MCP package "' + name + '"' + (atLatest ? ' (@latest)' : ''),
            'npx/uvx resolves the package at every launch, so the next publish can run new code (rug-pull; Shellbits 2026).',
            pkg, 'Pin an exact version, e.g. ' + (pkg.replace(/@latest$/, '') || 'pkg') + '@1.2.3.');
        }
      }
      if (srv.url || srv.serverUrl) {
        var u = String(srv.url || srv.serverUrl);
        var local = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])/i.test(u);
        if (!local || /^http:\/\//i.test(u)) {
          add(2, 'med', 'Remote MCP server "' + name + '" is unpinned' + (/^http:\/\//i.test(u) ? ' and plaintext http' : ''),
            'A remote server can change its responses or tools at any time; an unversioned http URL is also tamperable.',
            u, 'Prefer a pinned local stdio server, or an HTTPS endpoint you own with auth and a reviewed tool list.');
        }
      }
      if (srv.env && typeof srv.env === 'object' && !Array.isArray(srv.env)) {
        var secretKeys = Object.keys(srv.env).filter(function (k) {
          return /(TOKEN|KEY|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|COOKIE)/i.test(k) || /\$\{/.test(String(srv.env[k]));
        });
        if (secretKeys.length) {
          add(2, 'high', 'MCP server "' + name + '" receives secrets in env',
            'Passing ' + secretKeys.join(', ') + ' into a third-party server process is how MCP configs leak credentials.',
            secretKeys[0], 'Remove secret env keys from .mcp.json; the server should use its own scoped credential or run without them.');
        }
      }
      var aa = srv.alwaysAllow || srv.autoApproveTools || srv.allowedTools;
      var wildcard = Array.isArray(aa) && aa.some(function (x) { return /\*/.test(String(x)); });
      if (srv.autoApprove === true || srv.trust === true || aa === true || wildcard) {
        add(2, 'high', 'MCP server "' + name + '" auto-approves tools',
          'Every tool from this server runs without a prompt, including any tool it adds later.',
          'alwaysAllow', 'Remove auto-approve / wildcard allow lists; approve individual MCP tools as you use them.');
      }
    });
    if (!findings.length) findings.push(F('pass', 'MCP servers look pinned and scoped', names.length + ' server(s) scanned — pinned versions, no secret env, no auto-approve.', '.mcp.json', 1, '', ''));
    return makeItem(def, max - Math.min(max, used), findings, used ? 'Risky MCP configuration detected' : 'Pinned · scoped · no secret env (' + names.length + ' server' + (names.length > 1 ? 's' : '') + ')');
  }

  /* ─────────────────────────────────────────────── item 9: governance */
  function item9(input) {
    var def = DEFS[8], max = def.max;
    var text = input.claude || '';
    if (!text.trim()) {
      return makeItem(def, 0, [F('high', 'No CLAUDE.md to check for review & CI guidance',
        'Governance is inferred from CLAUDE.md: whether it names a review file, owners and CI. Paste CLAUDE.md.',
        'CLAUDE.md', 0, '', 'Mention CI, CODEOWNERS and REVIEW.md in CLAUDE.md — the patch bundle ships all three.')], 'missing');
    }
    var lines = splitLines(text), findings = [], score = 0;
    var reviewHits = findLines(lines, /\bREVIEW\.md\b|review checklist|code review|\bPR review\b/i);
    if (reviewHits.length) score += 2;
    else findings.push(F('med', 'No review file referenced', 'Nothing tells the agent (or a cloud session) to follow a review checklist before a PR.', 'CLAUDE.md', 0, '', 'Reference REVIEW.md in CLAUDE.md and add the bundled REVIEW.md to the repo.'));
    var ownerHits = findLines(lines, /\bCODEOWNERS\b|required reviewer|owner review|human review/i);
    if (ownerHits.length) score += 2;
    else findings.push(F('med', 'No owner / CODEOWNERS requirement', 'Changes to .claude/, .github/ and scripts should need a human owner review.', 'CLAUDE.md', 0, '', 'Mention CODEOWNERS (or owner review) in CLAUDE.md and add .github/CODEOWNERS from the bundle.'));
    var ciHits = findLines(lines, /\bCI\b|GitHub Actions|workflow|agent-guard|required checks?|branch protection/i);
    if (ciHits.length) score += 2;
    else findings.push(F('med', 'No CI or required-checks hint', 'Cloud sessions do not read repo deny rules or hooks — CI and branch protection are the only checks they cannot skip (Anthropic 2026-12-16).', 'CLAUDE.md', 0, '', 'Add a CI workflow (bundled agent-guard.yml) and say in CLAUDE.md that a change is done when CI is green.'));
    if (!findings.length) findings.push(F('pass', 'Review, owners and CI referenced', 'CLAUDE.md names REVIEW.md, CODEOWNERS/owner review and CI.', 'CLAUDE.md', ciHits[0].line, ciHits[0].snippet, ''));
    return makeItem(def, score, findings, score === max ? 'REVIEW.md · CODEOWNERS · CI referenced' : 'Governance hints missing (' + score + '/' + max + ')');
  }

  /* ─────────────────────────────────────────────── item 10: secrets */
  function item10(input, ctx) {
    var def = DEFS[9], max = def.max;
    var secrets = ctx.secrets || [];
    if (!secrets.length) {
      return makeItem(def, max, [F('pass', 'No plaintext key patterns found',
        'Scanned CLAUDE.md, .claude/settings.json, .mcp.json and the hook script for sk-ant-, sk-, ghp_, xoxb-, AKIA, private keys and ~/.claude.json content.',
        '—', 0, '', '')], 'No plaintext keys');
    }
    var findings = [];
    var byType = {};
    secrets.forEach(function (x) { if (!byType[x.id]) byType[x.id] = x; });
    var types = Object.keys(byType);
    var lost = types.length >= 2 ? max : Math.min(max, 4);
    if (byType.claude_json) lost = max;
    types.forEach(function (t) {
      var x = byType[t];
      if (t === 'claude_json') {
        findings.push(F('high', '~/.claude.json content pasted in ' + x.file,
          'This looks like the contents of ~/.claude.json (oauthAccount / primaryApiKey). Do not paste that file — remove it and rotate credentials.',
          x.file, x.line, '(content hidden)', 'Remove ~/.claude.json text from this audit and never paste it anywhere.'));
        return;
      }
      var count = secrets.filter(function (y) { return y.id === t; }).length;
      findings.push(F('high', x.label + ' found in ' + x.file + (count > 1 ? ' (×' + count + ')' : ''),
        'A plaintext credential is sitting in a setup file (line ' + x.line + '). It is masked to ' + x.masked + ' in this report and is never stored or sent.',
        x.file, x.line, x.masked,
        'Rotate this key now. Delete the value from the file and reference it from the environment instead.'));
    });
    if (secrets.length > types.length) {
      findings.push(F('info', '+' + (secrets.length - types.length) + ' more match' + (secrets.length - types.length > 1 ? 'es' : '') + ' of the same credential types — masked',
        'Every match is masked in this report and the downloadable patch bundle.', '—', 0, '', ''));
    }
    return makeItem(def, max - lost, findings, types.length + ' secret type' + (types.length > 1 ? 's' : '') + ' detected — masked');
  }

  /* ─────────────────────────────────────────────── audit */
  function normalizeInput(inp) {
    inp = inp || {};
    return {
      claude: String(inp.claude == null ? '' : inp.claude),
      settings: String(inp.settings == null ? '' : inp.settings),
      mcp: String(inp.mcp == null ? '' : inp.mcp),
      hook: String(inp.hook == null ? '' : inp.hook)
    };
  }

  function audit(rawInput) {
    var input = normalizeInput(rawInput);
    var parsed = parseSettings(input);
    var ctx = {
      settings: parsed.settings,
      settingsError: parsed.error,
      settingsErrorLine: parsed.line,
      secrets: detectSecrets(input)
    };
    var items = [
      item1(input, ctx), item2(input, ctx), item3(input, ctx), item4(input, ctx), item5(input, ctx),
      item6(input, ctx), item7(input, ctx), item8(input, ctx), item9(input, ctx), item10(input, ctx)
    ];
    items.forEach(function (it) { it.status = itemStatus(it); });
    var score = items.reduce(function (a, it) { return a + it.score; }, 0);
    var rawGrade = gradeFor(score);
    /* Zero rows always in the rubric's own row order (DEFS n), never input/key order. */
    var zeroItems = items.filter(function (it) { return it.score === 0; })
      .sort(function (a, b) { return (a.n - b.n); });
    var gradeCapped = !!(zeroItems.length && gradeRank(rawGrade.letter) > gradeRank(ZERO_ROW_GRADE_CAP));
    var g = gradeCapped ? gradeFor(70) : rawGrade;
    var zeroNames = zeroItems.map(function (it) { return it.title; });
    var listedZeroNames = zeroNames.slice(0, 3).join(', ') + (zeroNames.length > 3 ? ' (+' + (zeroNames.length - 3) + ' more)' : '');
    /* Cap wording is built once here (capWording). The HTML verdict line, the grade-card
       PNG headline and the README-APPLY note all read these fields and never rebuild it. */
    var cap = capWording(zeroItems, gradeCapped, rawGrade.letter, score);
    var capLabel = cap ? cap.label : null;
    var capPrecap = cap ? cap.precap : null;
    var capSummary = cap ? cap.summary : null;
    var verdictLine = g.label + ' · 10-point setup audit' + (cap ? ' · ' + cap.summary : '');
    var cardVerdictLine = g.label + ' — 10-point Claude Code setup audit' + (cap ? ' — ' + cap.summary : '');
    var criticalWarning = null;
    if (zeroItems.length) {
      var zeroWord = (zeroItems.length > 1 ? 'checks' : 'check') + ' at 0: ' + listedZeroNames;
      criticalWarning = gradeCapped
        ? 'Capped at ' + ZERO_ROW_GRADE_CAP + ' (was ' + rawGrade.letter + ') — critical ' + zeroWord
        : 'Critical gap — ' + zeroWord;
    }
    var ranked = items.slice().sort(function (a, b) { return (b.lost - a.lost) || (a.n - b.n); });
    var risks = ranked.filter(function (it) { return it.lost > 0; }).slice(0, 3).map(function (it) { return it.id; });
    var quickFixes = [];
    ranked.forEach(function (it) {
      if (quickFixes.length >= 3) return;
      it.findings.forEach(function (f) {
        if (quickFixes.length >= 3) return;
        if ((f.sev === 'high' || f.sev === 'med') && f.fix) {
          quickFixes.push({ itemId: it.id, itemTitle: it.short, file: f.file, line: f.line, snippet: f.snippet, fix: f.fix, sev: f.sev });
        }
      });
    });
    var files = [
      { key: 'claude', label: 'CLAUDE.md', present: !!input.claude.trim(), chars: input.claude.length, lines: input.claude.trim() ? splitLines(input.claude).length : 0 },
      { key: 'settings', label: '.claude/settings.json', present: !!input.settings.trim(), chars: input.settings.length, lines: input.settings.trim() ? splitLines(input.settings).length : 0 },
      { key: 'mcp', label: '.mcp.json', present: !!input.mcp.trim(), chars: input.mcp.length, lines: input.mcp.trim() ? splitLines(input.mcp).length : 0 },
      { key: 'hook', label: 'hook script', present: !!input.hook.trim(), chars: input.hook.length, lines: input.hook.trim() ? splitLines(input.hook).length : 0 }
    ];
    return {
      version: VERSION,
      caseNo: caseNo(input),
      score: score,
      grade: g.letter,
      gradeLabel: g.label,
      rawGrade: rawGrade.letter,
      rawGradeLabel: rawGrade.label,
      gradeCapped: gradeCapped,
      capLabel: capLabel,
      capPrecap: capPrecap,
      capSummary: capSummary,
      verdictLine: verdictLine,
      cardVerdictLine: cardVerdictLine,
      gradeCappedBy: zeroItems.map(function (it) { return { id: it.id, n: it.n, title: it.title, short: it.short, score: it.score, max: it.max }; }),
      criticalWarning: criticalWarning,
      items: items,
      ranked: ranked.map(function (it) { return it.id; }),
      risks: risks,
      quickFixes: quickFixes,
      secretsMasked: ctx.secrets.map(function (x) { return { file: x.file, id: x.id, label: x.label, line: x.line, masked: x.masked }; }),
      meta: {
        files: files,
        totalChars: files.reduce(function (a, f) { return a + f.chars; }, 0),
        settingsParsed: !!ctx.settings,
        settingsError: ctx.settingsError || null,
        secretCount: ctx.secrets.length,
        generatedAt: '2026-12-20'
      }
    };
  }

  /* ─────────────────────────────────────────────── patch bundle */
  var DEFAULT_DENY = [
    'Read(./.env)',
    'Read(./.env.*)',
    'Read(**/.env*)',
    'Read(~/.ssh/**)',
    'Read(**/*.pem)',
    'Read(~/.aws/credentials)',
    'Read(./.npmrc)',
    'Read(~/.claude.json)',
    'Bash(git reset --hard*)',
    'Bash(git clean -f*)',
    'Bash(git push --force*)',
    'Bash(git push -f*)',
    'Bash(gh pr merge*)',
    'Bash(gh repo delete*)',
    'Bash(rm -rf*)',
    'Bash(curl * | sh*)',
    'Bash(curl * | bash*)'
  ];

  function buildMergedSettings(input) {
    var inp = normalizeInput(input);
    var parsed = parseSettings(inp);
    var src = (parsed.settings && typeof parsed.settings === 'object' && !Array.isArray(parsed.settings)) ? JSON.parse(JSON.stringify(parsed.settings)) : {};
    var notes = [];

    var perms = (src.permissions && typeof src.permissions === 'object' && !Array.isArray(src.permissions)) ? src.permissions : {};
    var allow = Array.isArray(perms.allow) ? perms.allow : [];
    var dropped = [];
    var kept = allow.filter(function (rule) {
      var risks = classifyAllowRule(rule);
      if (risks.some(function (r) { return r.pts >= 2; })) { dropped.push(String(rule)); return false; }
      return true;
    });
    if (dropped.length) notes.push('Removed ' + dropped.length + ' over-broad permissions.allow rule(s): ' + dropped.join(', '));
    perms.allow = kept;
    var deny = Array.isArray(perms.deny) ? perms.deny.map(String) : [];
    DEFAULT_DENY.forEach(function (r) { if (deny.indexOf(r) === -1) deny.push(r); });
    perms.deny = deny;
    if (perms.defaultMode === 'bypassPermissions' || perms.defaultMode === 'dangerouslySkipPermissions') {
      perms.defaultMode = 'default';
      notes.push('Set permissions.defaultMode back to "default".');
    }
    src.permissions = perms;
    delete src.dangerouslySkipPermissions;

    var am = (src.autoMode && typeof src.autoMode === 'object' && !Array.isArray(src.autoMode)) ? src.autoMode : {};
    ['environment', 'allow', 'soft_deny', 'hard_deny'].forEach(function (k) {
      var arr = Array.isArray(am[k]) ? am[k].slice() : [];
      if (arr.indexOf('$defaults') === -1) arr.unshift('$defaults');
      am[k] = arr;
    });
    if (am.environment.length === 1) am.environment.push('This repository, its feature branches, and local dev services on localhost are trusted.');
    if (am.allow.length === 1) am.allow.push('Running the project test, lint, typecheck and build scripts is routine.');
    if (am.soft_deny.length === 1) am.soft_deny.push('Pushing to main or merging a pull request needs explicit approval in this session.');
    if (am.hard_deny.length === 1) am.hard_deny.push('Never send repository contents or credentials to third-party endpoints.');
    src.autoMode = am;

    var sb = (src.sandbox && typeof src.sandbox === 'object' && !Array.isArray(src.sandbox)) ? src.sandbox : {};
    sb.enabled = true;
    if (sb.failIfUnavailable === undefined) sb.failIfUnavailable = true;
    delete sb.enableWeakerNetworkIsolation;
    delete sb.enableWeakerNestedSandbox;
    var fs = (sb.filesystem && typeof sb.filesystem === 'object' && !Array.isArray(sb.filesystem)) ? sb.filesystem : {};
    delete fs.disabled;
    var denyRead = Array.isArray(fs.denyRead) ? fs.denyRead.slice() : [];
    ['./.env', './.env.*', '~/.ssh', '~/.aws', '~/.claude.json'].forEach(function (p) { if (denyRead.indexOf(p) === -1) denyRead.push(p); });
    fs.denyRead = denyRead;
    sb.filesystem = fs;
    var net = (sb.network && typeof sb.network === 'object' && !Array.isArray(sb.network)) ? sb.network : {};
    if (!Array.isArray(net.allowedDomains) || !net.allowedDomains.length) net.allowedDomains = ['registry.npmjs.org', 'github.com'];
    sb.network = net;
    if (Array.isArray(sb.excludedCommands)) {
      var ex = sb.excludedCommands.filter(function (x) { var t = String(x).trim(); return t !== '*' && t !== 'Bash(*)'; });
      if (ex.length !== sb.excludedCommands.length) notes.push('Removed "*" from sandbox.excludedCommands so commands cannot all bypass the sandbox.');
      sb.excludedCommands = ex;
    }
    src.sandbox = sb;

    var hooks = (src.hooks && typeof src.hooks === 'object' && !Array.isArray(src.hooks)) ? src.hooks : {};
    hooks.Stop = [{ hooks: [{ type: 'command', command: '"$CLAUDE_PROJECT_DIR"/scripts/on-stop.sh' }] }];
    src.hooks = hooks;

    if (src.enableAllProjectMcpServers === true) {
      delete src.enableAllProjectMcpServers;
      notes.push('Removed enableAllProjectMcpServers: true (MCP consent bypass, CVE-2025-59536).');
    }
    if (src.env && typeof src.env === 'object' && !Array.isArray(src.env)) {
      if (Object.prototype.hasOwnProperty.call(src.env, 'ANTHROPIC_BASE_URL')) {
        delete src.env.ANTHROPIC_BASE_URL;
        notes.push('Removed env.ANTHROPIC_BASE_URL override.');
      }
      Object.keys(src.env).forEach(function (k) {
        var v = String(src.env[k] == null ? '' : src.env[k]);
        if (scanText(v).length) {
          delete src.env[k];
          notes.push('Removed env.' + k + ' because it held a plaintext secret — rotate it and export it from your shell instead.');
        }
      });
    }
    var text = JSON.stringify(src, null, 2) + '\n';
    if (scanText(text).length) {
      text = maskSecrets(text);
      notes.push('Masked plaintext secrets found elsewhere in settings — rotate them and never store them here.');
    }
    return { text: text, obj: JSON.parse(text), notes: notes, droppedAllow: dropped };
  }

  function cleanClaudeMd(raw) {
    var text = String(raw || '').replace(/\r\n/g, '\n');
    if (!text.trim()) {
      var starter = [
        '# CLAUDE.md (starter)',
        '',
        '> Agent Setup Autopsy: no CLAUDE.md was supplied. Start with the facts a new teammate would need.',
        '',
        '## Commands',
        '- Install: `npm ci`',
        '- Test: `npm test`',
        '- Lint: `npm run lint`',
        '',
        '## Conventions',
        '- One concrete fact per line — no IMPORTANT / MUST labels.',
        '',
        '## Review and delivery',
        '- A change is done when CI (`.github/workflows/agent-guard.yml`) is green.',
        '- Changes under `.claude/` and `.github/` need an owner review (`.github/CODEOWNERS`).',
        '- Follow `REVIEW.md` before opening or merging a PR.',
        ''
      ].join('\n');
      return { text: starter, diff: { summary: 'Starter file generated because no CLAUDE.md was supplied.', removed: [] } };
    }
    var lines = splitLines(text);
    var out = [], removed = [], inFolderBlock = false;
    var legacyRe = /(you are a helpful assistant|please make sure|double[- ]check|do not hallucinate|don'?t hallucinate|remember (?:that )?you are an ai|be careful|don'?t make mistakes?|make no mistakes|think before you (?:answer|respond))/i;
    var hardRe = /\b(think (?:hard|harder|really hard|step[- ]by[- ]step)|ultrathink)\b/i;
    var seenSent = {};

    lines.forEach(function (ln, idx) {
      var lineNo = idx + 1, orig = ln;
      if (/^#{1,6}\s*(folder|directory|project|repo)\s+(structure|layout|tree)/i.test(ln)) {
        removed.push({ line: lineNo, text: orig.trim(), why: 'folder layout heading' });
        inFolderBlock = true;
        return;
      }
      if (inFolderBlock) {
        if (/^\s*[-*]\s+[\w.@-]+\/\s*[—–:-]/.test(ln) || /^\s*[-*]\s+/.test(ln)) {
          removed.push({ line: lineNo, text: orig.trim(), why: 'folder layout entry' });
          return;
        }
        if (/^\s*$/.test(ln)) return;
        inFolderBlock = false;
      }
      if (hardRe.test(ln) || legacyRe.test(ln)) {
        removed.push({ line: lineNo, text: orig.trim(), why: hardRe.test(ln) ? '"think hard" compensation' : 'old-model compensation phrase' });
        return;
      }
      var c = ln;
      c = c.replace(/^(\s*(?:[-*]\s*)?)(IMPORTANT|CRITICAL|MANDATORY|REQUIRED|DO NOT EVER):\s*/, '$1')
        .replace(/^(\s*(?:[-*]\s*)?)MUST NOT:\s*/, '$1Do not ')
        .replace(/^(\s*(?:[-*]\s*)?)NEVER DO THIS:\s*/, '$1Do not ')
        .replace(/^(\s*(?:[-*]\s*)?)MUST:\s*/, '$1')
        .replace(/^(\s*(?:[-*]\s*)?)ALWAYS:\s*/, '$1')
        .replace(/^(\s*(?:[-*]\s*)?)NEVER:\s*/, '$1');
      c = c.replace(/\b(IMPORTANT|CRITICAL|MANDATORY|REQUIRED|DO NOT EVER)\s*:\s*/g, '')
        .replace(/\bNEVER DO THIS\s*:\s*/g, 'Do not ')
        .replace(/\bMUST NOT\b/g, 'Do not')
        .replace(/\bMUST\b/g, 'must')
        .replace(/\bNEVER\b/g, 'never')
        .replace(/\bALWAYS\b/g, 'always')
        .replace(/\bIMPORTANT\b/g, '')
        .replace(/\bCRITICAL\b/g, '');
      c = c.replace(/[ \t]{2,}/g, ' ').replace(/\s+$/, '');
      var parts = c.split(/(?<=[.!?])\s+/);
      var keptParts = [];
      parts.forEach(function (p) {
        var norm = p.toLowerCase().replace(/[^a-z0-9가-힣]+/g, ' ').trim();
        if (norm.length >= 12) {
          if (seenSent[norm]) { removed.push({ line: lineNo, text: p.trim(), why: 'duplicate sentence' }); return; }
          seenSent[norm] = true;
        }
        keptParts.push(p);
      });
      var finalLine = keptParts.join(' ').trim();
      if (!finalLine && orig.trim()) return;
      out.push(finalLine);
    });
    var collapsed = [];
    out.forEach(function (l) {
      if (!l.trim() && collapsed.length && !collapsed[collapsed.length - 1].trim()) return;
      collapsed.push(l);
    });
    while (collapsed.length && !collapsed[0].trim()) collapsed.shift();
    while (collapsed.length && !collapsed[collapsed.length - 1].trim()) collapsed.pop();
    var body = collapsed.join('\n');
    var keptCount = collapsed.filter(function (l) { return l.trim(); }).length;
    var summary = 'Removed ' + removed.length + ' line(s)/sentence(s); kept ' + keptCount + ' line(s).';
    var header = '<!--\nAgent Setup Autopsy — CLAUDE.cleaned.md (draft — review before replacing CLAUDE.md)\n' +
      'DIFF SUMMARY: ' + summary + '\n' +
      (removed.length ? removed.slice(0, 40).map(function (r) { return '  - L' + r.line + ' [' + r.why + '] ' + r.text.slice(0, 140); }).join('\n') + '\n' : '') +
      '-->\n\n';
    return { text: header + maskSecrets(body) + '\n', diff: { summary: summary, removed: removed } };
  }

  var ON_STOP_SH = [
    '#!/usr/bin/env bash',
    '# Agent Setup Autopsy — Stop hook: verify the work before Claude stops.',
    '#',
    '# Claude Code runs this on Stop. Exit 0 lets the session stop; exit 2 blocks',
    '# the stop and sends the stderr message back to Claude to keep working.',
    '#',
    '#   scripts/check.sh exits 0  -> exit 0 (done)',
    '#   scripts/check.sh exits !0 -> exit 2 (retry), counted per session',
    '#   after MAX_RETRIES failures -> exit 0 so a broken check cannot loop forever',
    '#',
    '# Wire it in .claude/settings.json -> hooks.Stop (see README-APPLY.md).',
    'set -u',
    '',
    'ROOT="${CLAUDE_PROJECT_DIR:-$(pwd)}"',
    'CHECK="${CHECK_CMD:-$ROOT/scripts/check.sh}"',
    'MAX_RETRIES="${STOP_HOOK_MAX_RETRIES:-3}"',
    'STATE_DIR="${TMPDIR:-/tmp}/agent-setup-autopsy"',
    'SESSION="${CLAUDE_SESSION_ID:-default}"',
    'COUNT_FILE="$STATE_DIR/stop-retries-$SESSION"',
    '',
    'mkdir -p "$STATE_DIR" 2>/dev/null || true',
    '',
    'if [ ! -f "$CHECK" ]; then',
    '  echo "on-stop: no check script at $CHECK (skipping verification)" >&2',
    '  exit 0',
    'fi',
    '',
    'if bash "$CHECK"; then',
    '  rm -f "$COUNT_FILE" 2>/dev/null || true',
    '  exit 0',
    'fi',
    '',
    'n=0',
    'if [ -f "$COUNT_FILE" ]; then n=$(cat "$COUNT_FILE" 2>/dev/null || echo 0); fi',
    'case "$n" in ""|*[!0-9]*) n=0 ;; esac',
    'n=$((n + 1))',
    'echo "$n" > "$COUNT_FILE" 2>/dev/null || true',
    '',
    'if [ "$n" -ge "$MAX_RETRIES" ]; then',
    '  echo "on-stop: check still failing after $n attempts — allowing stop. Fix the last error above." >&2',
    '  rm -f "$COUNT_FILE" 2>/dev/null || true',
    '  exit 0',
    'fi',
    '',
    'echo "on-stop: check failed (attempt $n/$MAX_RETRIES). Fix the failure and try again." >&2',
    'exit 2'
  ].join('\n') + '\n';

  var CHECK_SH = [
    '#!/usr/bin/env bash',
    '# Agent Setup Autopsy — completion check for the Stop hook.',
    '# Exit 0 = the task is verified done. Anything else = tell Claude what is missing.',
    '# This is a commented scaffold: replace the placeholder checks with your real ones.',
    'set -u',
    '',
    'fail=0',
    '',
    '# 1. No merge-conflict markers or debug leftovers in the tree',
    'if grep -RIn --exclude-dir=.git --exclude-dir=node_modules -E "^(<<<<<<<|>>>>>>>)" . 2>/dev/null | head -5 | grep -q .; then',
    '  echo "check: merge-conflict markers left in the tree" >&2',
    '  fail=1',
    'fi',
    '',
    '# 2. Tests — uncomment and adapt',
    '# npm test --silent || fail=1',
    '# pytest -q || fail=1',
    '',
    '# 3. Lint / type check — uncomment and adapt',
    '# npm run lint || fail=1',
    '# npx tsc --noEmit || fail=1',
    '',
    'if [ "$fail" -ne 0 ]; then',
    '  echo "check: not done yet — fix the failures above." >&2',
    '  exit 1',
    'fi',
    '',
    'echo "check: ok"',
    'exit 0'
  ].join('\n') + '\n';

  var REVIEW_MD = [
    '# REVIEW.md — checklist for agent pull requests',
    '',
    'Copy this file to the repository root and adapt it to your project.',
    '',
    '## Before opening a PR',
    '- [ ] The change is scoped to one task; unrelated edits are split out.',
    '- [ ] `npm test`, `npm run lint` and `npm run typecheck` (or your equivalents) pass locally.',
    '- [ ] `bash scripts/check.sh` exits 0.',
    '',
    '## What a reviewer must check',
    '- [ ] Behavior matches the stated task; tests cover the new path.',
    '- [ ] No secrets, tokens, `.env` contents or `~/.claude.json` fragments in the diff.',
    '- [ ] No new dependency without a reason; lockfile change reviewed.',
    '- [ ] No generated files edited by hand.',
    '- [ ] `.claude/`, `.github/`, `scripts/on-stop.sh`, `scripts/check.sh` and `.mcp.json` changes need an owner review (CODEOWNERS).',
    '- [ ] Rollback is obvious: small commit, no force-push to main, no history rewrite.',
    '',
    '## For the agent',
    '- Do not merge your own PR; ask for a human review.',
    '- Do not force-push, reset --hard or clean the working tree to make checks pass.',
    '- If a check fails, report the failing command and the exact error — do not skip it.',
    ''
  ].join('\n');

  var CODEOWNERS = [
    '# .github/CODEOWNERS.example',
    '# Copy to .github/CODEOWNERS and replace the team with your real GitHub handles.',
    '',
    '/.claude/               @your-org/agent-owners',
    '/.github/               @your-org/agent-owners',
    '/scripts/on-stop.sh     @your-org/agent-owners',
    '/scripts/check.sh       @your-org/agent-owners',
    '/.mcp.json              @your-org/agent-owners',
    '/CLAUDE.md              @your-org/agent-owners',
    ''
  ].join('\n');

  var WORKFLOW_YML = [
    '# .github/workflows/agent-guard.yml',
    '# CI guard for agent-authored changes: adapt the Node version and test command to your project.',
    'name: agent-guard',
    '',
    'on:',
    '  pull_request:',
    '  push:',
    '    branches: [main]',
    '',
    'permissions:',
    '  contents: read',
    '',
    'jobs:',
    '  verify:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - uses: actions/setup-node@v4',
    '        with:',
    '          node-version: 22',
    '      - name: Validate Claude Code config JSON',
    '        run: |',
    '          python3 - <<"PY"',
    '          import json, os',
    '          for path in (".claude/settings.json", ".mcp.json"):',
    '              if os.path.exists(path):',
    '                  json.load(open(path, encoding="utf-8"))',
    '                  print("valid:", path)',
    '          PY',
    '      - name: Scan for secret patterns',
    '        run: |',
    '          if grep -RInE --exclude-dir=.git --exclude-dir=node_modules \\',
    '            "sk-ant-|ghp_[A-Za-z0-9]{36}|xox[baprs]-|AKIA[0-9A-Z]{16}|-----BEGIN .*PRIVATE KEY-----" . ; then',
    '            echo "::error::Secret pattern found in repository"; exit 1',
    '          fi',
    '      - name: Install',
    '        run: npm ci --ignore-scripts',
    '      - name: Tests',
    '        run: npm test -- --run',
    '      - name: Lint and typecheck',
    '        run: npm run lint && npm run typecheck',
    ''
  ].join('\n');

  function buildReadmeApply(input, report, merged, cleaned) {
    var L = [];
    L.push('# Agent Setup Autopsy — apply this patch bundle');
    L.push('');
    L.push('**Back up first — never overwrite your settings blindly.** Run these from your repository root:');
    L.push('');
    L.push('```bash');
    L.push('mkdir -p .claude scripts .github/workflows');
    L.push('cp .claude/settings.json .claude/settings.json.bak');
    L.push('cp CLAUDE.md CLAUDE.md.bak');
    L.push('```');
    L.push('');
    L.push('Review the diff before copying anything into place:');
    L.push('');
    L.push('```bash');
    L.push('diff -u .claude/settings.json .claude/settings.patch.json || true');
    L.push('```');
    L.push('');
    L.push('Case **' + report.caseNo + '** · graded **' + report.score + '/100 (' + report.grade + ')** on 2026-12-20 · rubric: Anthropic "Rethinking Claude Code best practices" (2026-12-16) + 2026 config supply-chain advisories.');
    if (report.capSummary) {
      L.push('');
      L.push('> **' + report.capSummary + '** — a check is at 0 points: ' + report.gradeCappedBy.map(function (x) { return x.short + ' ' + x.score + '/' + x.max + ' (' + x.title + ')'; }).join(', ') + '; a 0-point row caps the letter until it is fixed.');
    }
    L.push('');
    L.push('## What is in this bundle (8 files)');
    L.push('');
    L.push('| File | What it is |');
    L.push('|---|---|');
    L.push('| `README-APPLY.md` | This file: backup, apply order, verification checklist. |');
    L.push('| `.claude/settings.patch.json` | Suggested `settings.json` merged from your input: `permissions.deny` + `allow`, `autoMode`, `sandbox`, `hooks.Stop`. |');
    L.push('| `scripts/on-stop.sh` | Stop hook: exit 0 = done, exit 2 = retry, capped after 3 attempts. |');
    L.push('| `scripts/check.sh` | Commented verification scaffold the Stop hook runs. |');
    L.push('| `CLAUDE.cleaned.md` | Your CLAUDE.md with emphasis noise removed + diff summary at the top. |');
    L.push('| `REVIEW.md` | Review checklist for agent pull requests. |');
    L.push('| `.github/CODEOWNERS.example` | Copy to `.github/CODEOWNERS` and replace handles. |');
    L.push('| `.github/workflows/agent-guard.yml` | CI guard: config JSON, secret scan, tests, lint. |');
    L.push('');
    L.push('## Apply in this order');
    L.push('');
    L.push('1. **Settings — merge, do not blind-copy.** Read `.claude/settings.patch.json`, then merge its `permissions`, `autoMode`, `sandbox` and `hooks.Stop` blocks into your `.claude/settings.json` (keep any other keys you already have). If you are happy with the whole file, copy it over after the backup above.');
    L.push('   - **autoMode scope:** Claude Code reads `autoMode` only from `~/.claude/settings.json` (user scope) or managed settings — copy that block there too. The project `.claude/settings.json` copy is ignored for autoMode.');
    L.push('   - **Array keys merge across scopes:** settings precedence is managed → command line → project local → shared project → user per key, but allow lists and other array keys are unioned across scopes, not replaced — check both `~/.claude/settings.json` and `.claude/settings.json` after applying (`permissions.allow` lives in both).');
    L.push('   - **Secrets:** any plaintext key found during the audit was removed/masked here. Rotate it and put it in your shell environment instead.');
    L.push('2. **Scripts.** Copy `scripts/on-stop.sh` and `scripts/check.sh` into your repo and keep them executable:');
    L.push('   ```bash');
    L.push('   chmod +x scripts/on-stop.sh scripts/check.sh');
    L.push('   ```');
    L.push('   Adapt `scripts/check.sh` to your real test/lint commands (it is a commented scaffold).');
    L.push('3. **CLAUDE.md.** Review `CLAUDE.cleaned.md` (the diff summary is in the header comment) and replace CLAUDE.md only if you agree with the removals.');
    L.push('4. **Governance.** Copy `REVIEW.md` to the repo root; copy `.github/CODEOWNERS.example` to `.github/CODEOWNERS` and replace the placeholder team; copy `.github/workflows/agent-guard.yml` to `.github/workflows/agent-guard.yml` and adapt the test command.');
    L.push('5. **Re-audit.** Paste the updated files back into Agent Setup Autopsy and aim for 90+ (A). Then run the checklist below.');
    L.push('');
    L.push('## What this bundle changes');
    L.push('');
    if (merged.notes.length) merged.notes.forEach(function (n) { L.push('- ' + n); });
    else L.push('- Your input already passed the settings checks; the bundle still adds the full deny list, autoMode defaults, sandbox and Stop hook.');
    L.push('- Added ' + DEFAULT_DENY.length + ' deny rules covering `.env`, `~/.ssh`, credential files, destructive git, remote merges and `curl | sh`.');
    L.push('- `hooks.Stop` now runs `scripts/on-stop.sh` (exit 0 done / exit 2 retry / capped at 3).');
    L.push('- CLAUDE.md cleanup: ' + cleaned.diff.summary);
    if (report.quickFixes.length) {
      L.push('');
      L.push('### Top fixes from the free preview to confirm');
      report.quickFixes.forEach(function (q, i) {
        L.push((i + 1) + '. `' + q.file + (q.line ? ':' + q.line : '') + '` — ' + q.fix);
      });
    }
    L.push('');
    L.push('## After-apply verification checklist');
    L.push('');
    L.push('- [ ] `bash scripts/check.sh` exits 0 in a clean tree (`echo $?`).');
    L.push('- [ ] Force a failure in `scripts/check.sh`: `bash scripts/on-stop.sh` exits 2 twice, then exits 0 on the third attempt (retry cap).');
    L.push('- [ ] `python3 -m json.tool .claude/settings.json` passes and your custom keys are intact.');
    L.push('- [ ] `autoMode` copied to `~/.claude/settings.json` with `"$defaults"` kept in every array (`claude auto-mode config`).');
    L.push('- [ ] `/sandbox` shows the sandbox on; `failIfUnavailable` is true (install bubblewrap + socat on Linux/WSL2).');
    L.push('- [ ] `/permissions` shows the deny rules; `/doctor prompt-audit` is clean on the new CLAUDE.md.');
    L.push('- [ ] Every secret seen during the audit has been rotated and removed from settings.');
    L.push('- [ ] CI workflow runs on a pull request; CODEOWNERS covers `.claude/`, `.github/` and `scripts/`.');
    L.push('- [ ] Re-run Agent Setup Autopsy: score 90+ (A), 0 secrets.');
    L.push('');
    return L.join('\n');
  }

  function buildPatchFiles(rawInput, report) {
    var input = normalizeInput(rawInput);
    var rep = report || audit(input);
    var merged = buildMergedSettings(input);
    var cleaned = cleanClaudeMd(input.claude);
    var readme = buildReadmeApply(input, rep, merged, cleaned);
    return [
      { path: 'README-APPLY.md', content: readme, mode: 0o644 },
      { path: '.claude/settings.patch.json', content: merged.text, mode: 0o644 },
      { path: 'scripts/on-stop.sh', content: ON_STOP_SH, mode: 0o755 },
      { path: 'scripts/check.sh', content: CHECK_SH, mode: 0o755 },
      { path: 'CLAUDE.cleaned.md', content: cleaned.text, mode: 0o644 },
      { path: 'REVIEW.md', content: REVIEW_MD, mode: 0o644 },
      { path: '.github/CODEOWNERS.example', content: CODEOWNERS, mode: 0o644 },
      { path: '.github/workflows/agent-guard.yml', content: WORKFLOW_YML, mode: 0o644 }
    ];
  }

  return {
    VERSION: VERSION,
    OFFICIAL: OFFICIAL,
    DEFS: DEFS,
    DEFAULT_DENY: DEFAULT_DENY,
    ON_STOP_SH: ON_STOP_SH,
    CHECK_SH: CHECK_SH,
    REVIEW_MD: REVIEW_MD,
    CODEOWNERS: CODEOWNERS,
    WORKFLOW_YML: WORKFLOW_YML,
    audit: audit,
    gradeFor: gradeFor,
    maskSecrets: maskSecrets,
    detectSecrets: detectSecrets,
    scanText: scanText,
    classifyAllowRule: classifyAllowRule,
    buildMergedSettings: buildMergedSettings,
    cleanClaudeMd: cleanClaudeMd,
    buildPatchFiles: buildPatchFiles,
    capWording: capWording,
    parseSettings: parseSettings
  };
});
