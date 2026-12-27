/* Agent Setup Autopsy — intake, report rendering, unlock, patch ZIP, grade card.
 * No dependencies. The only network call is the Base RPC read when a payment is verified. */
(function () {
  'use strict';

  var USDC_ADDR = '0x7e00EB1D9723593FA9368494F745663a19755216';
  var USDC_CONTRACT = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
  var PRICE_USDC = 5;
  var TRANSFER_TOPIC = '0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef';
  /* CSP connect-src allows exactly these three Base RPC endpoints. */
  var RPC_URLS = ['https://mainnet.base.org', 'https://base.drpc.org', 'https://1rpc.io/base'];
  var LS_THEME = 'saa.theme.v1';
  var LS_UNLOCK = 'saa.unlock.v1';
  var LS_USED_TX = 'agentacc.used_tx.v1';
  var PRODUCT_ID = 'setup-autopsy';
  var NOT_FOUND_MSG = 'Transaction not found on Base. Check that you pasted the full tx hash from Base (not Ethereum mainnet or another network), or wait a moment if it is still confirming.';
  var RPC_FAIL_MSG = 'Could not reach Base RPC from this page. Your payment is unaffected — retry, or verify later with the same hash.';

  var FIELDS = ['claude', 'settings', 'mcp', 'hook'];
  var BUNDLE_DESC = {
    'README-APPLY.md': 'Backup commands, apply order (merge — do not blind-copy), re-verification checklist',
    '.claude/settings.patch.json': 'Merged suggestion: permissions.deny + allow, autoMode, sandbox, hooks.Stop',
    'scripts/on-stop.sh': 'Stop hook: exit 0 = done, exit 2 = retry, capped at 3 attempts',
    'scripts/check.sh': 'Commented verification scaffold the Stop hook runs',
    'CLAUDE.cleaned.md': 'Cleaned CLAUDE.md draft + diff summary at the top',
    'REVIEW.md': 'Review checklist for agent pull requests',
    '.github/CODEOWNERS.example': 'Copy to .github/CODEOWNERS and replace the handles',
    '.github/workflows/agent-guard.yml': 'CI: config JSON check, secret scan, tests, lint'
  };

  var state = { report: null, unlocked: null, activeTab: 'claude', bundleFiles: [] };

  function $(id) { return document.getElementById(id); }
  function on(el, ev, fn) { if (el) el.addEventListener(ev, fn); }
  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }
  function pad2(n) { return (n < 10 ? '0' : '') + n; }

  /* Verdict lines come from the engine (single source: report.verdictLine /
     report.cardVerdictLine, built from report.capSummary) so the HTML line, the grade-card
     PNG headline and the README-APPLY note cannot drift apart. This file only renders them. */
  function verdictLine(rep) {
    if (rep.verdictLine) return rep.verdictLine;
    var base = rep.gradeLabel + ' · 10-point setup audit';
    return rep.capSummary ? base + ' · ' + rep.capSummary : base;
  }
  function cardVerdictLine(rep) {
    if (rep.cardVerdictLine) return rep.cardVerdictLine;
    var base = rep.gradeLabel + ' — 10-point Claude Code setup audit';
    return rep.capSummary ? base + ' — ' + rep.capSummary : base;
  }

  function toast(msg) {
    var t = $('toast');
    t.textContent = msg;
    t.hidden = false;
    if (toast._t) clearTimeout(toast._t);
    toast._t = setTimeout(function () { t.hidden = true; }, 2600);
  }

  /* ───────────────────────────────────────────── theme */
  function setTheme(t) {
    document.documentElement.setAttribute('data-theme', t);
    try { localStorage.setItem(LS_THEME, t); } catch (e) {}
  }
  (function initTheme() {
    var saved = null;
    try { saved = localStorage.getItem(LS_THEME); } catch (e) {}
    if (saved === 'lab' || saved === 'paper') setTheme(saved);
  })();
  on($('theme'), 'click', function () {
    var cur = document.documentElement.getAttribute('data-theme');
    setTheme(cur === 'lab' ? 'paper' : 'lab');
  });

  /* ───────────────────────────────────────────── inputs */
  function getInput() {
    return {
      claude: $('in-claude').value || '',
      settings: $('in-settings').value || '',
      mcp: $('in-mcp').value || '',
      hook: $('in-hook').value || ''
    };
  }

  function updateMeta(field) {
    var ta = $('in-' + field);
    var val = ta ? ta.value : '';
    var lines = val ? val.replace(/\r\n/g, '\n').split('\n').length : 0;
    var meta = $('meta-' + field);
    if (meta) meta.textContent = val.length + ' chars · ' + lines + ' lines';
    var dot = $('dot-' + field);
    if (dot) dot.classList.toggle('on', val.trim().length > 0);
  }

  var secretTimer = null;
  function refreshSecretBanner() {
    var input = getInput();
    var hits = window.SetupAutopsy.detectSecrets(input);
    var banner = $('secret-banner'), text = $('secret-banner-text');
    if (!hits.length) {
      banner.hidden = true;
      text.textContent = '';
      return;
    }
    var seen = {}, parts = [];
    hits.forEach(function (h) {
      var k = h.id + '|' + h.file;
      if (seen[k]) return;
      seen[k] = 1;
      parts.push(h.label + ' in ' + h.file + ' (line ' + h.line + ', masked as ' + h.masked + ')');
    });
    text.textContent = 'Possible secret detected: ' + parts.slice(0, 3).join('; ') +
      (parts.length > 3 ? '; +' + (parts.length - 3) + ' more' : '') +
      '. It stays in this tab and is never stored or sent — remove it and rotate the key.';
    banner.hidden = false;
  }
  function scheduleSecretCheck() {
    if (secretTimer) clearTimeout(secretTimer);
    secretTimer = setTimeout(refreshSecretBanner, 120);
  }

  FIELDS.forEach(function (field) {
    var ta = $('in-' + field);
    on(ta, 'input', function () { updateMeta(field); scheduleSecretCheck(); });
    updateMeta(field);
  });

  function switchTab(name) {
    state.activeTab = name;
    Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) {
      var active = b.getAttribute('data-tab') === name;
      b.classList.toggle('active', active);
      b.setAttribute('aria-selected', active ? 'true' : 'false');
    });
    Array.prototype.forEach.call(document.querySelectorAll('.panel'), function (p) {
      var show = p.getAttribute('data-panel') === name;
      p.classList.toggle('active', show);
      p.hidden = !show;
    });
  }
  Array.prototype.forEach.call(document.querySelectorAll('.tab'), function (b) {
    on(b, 'click', function () { switchTab(b.getAttribute('data-tab')); });
  });

  /* file pick + drop */
  function readFileInto(field, file) {
    if (!file) return;
    var r = new FileReader();
    r.onload = function () {
      var ta = $('in-' + field);
      ta.value = String(r.result || '');
      updateMeta(field);
      refreshSecretBanner();
      toast('Loaded ' + file.name);
    };
    r.onerror = function () { toast('Could not read ' + file.name); };
    r.readAsText(file);
  }
  Array.prototype.forEach.call(document.querySelectorAll('[data-pick]'), function (btn) {
    on(btn, 'click', function () {
      var f = btn.getAttribute('data-pick');
      var inp = $('file-' + f);
      if (inp) inp.click();
    });
  });
  FIELDS.forEach(function (field) {
    var inp = $('file-' + field);
    on(inp, 'change', function () {
      if (inp.files && inp.files[0]) readFileInto(field, inp.files[0]);
      inp.value = '';
    });
    var panel = $('panel-' + field);
    on(panel, 'dragover', function (e) { e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; panel.classList.add('dragover'); });
    on(panel, 'dragleave', function () { panel.classList.remove('dragover'); });
    on(panel, 'drop', function (e) {
      e.preventDefault();
      panel.classList.remove('dragover');
      var f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
      if (f) readFileInto(field, f);
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll('[data-clear]'), function (btn) {
    on(btn, 'click', function () {
      var f = btn.getAttribute('data-clear');
      $('in-' + f).value = '';
      updateMeta(f);
      refreshSecretBanner();
    });
  });

  /* sample + run */
  function loadSample(key) {
    var s = window.SAA_SAMPLES && window.SAA_SAMPLES[key];
    if (!s) return;
    FIELDS.forEach(function (f) {
      $('in-' + f).value = s[f] || '';
      updateMeta(f);
    });
    refreshSecretBanner();
    runAudit(true);
  }
  on($('load-broken'), 'click', function () { loadSample('broken'); });
  on($('load-hardened'), 'click', function () { loadSample('hardened'); });

  function runAudit(scroll) {
    var input = getInput();
    if (!FIELDS.some(function (f) { return input[f].trim(); })) {
      toast('Paste CLAUDE.md or .claude/settings.json, or load a sample.');
      return;
    }
    state.report = window.SetupAutopsy.audit(input);
    render();
    var rep = $('report');
    rep.hidden = false;
    if (scroll) {
      try { rep.scrollIntoView({ block: 'start' }); } catch (e) { window.scrollTo(0, 0); }
    }
  }
  on($('run-audit'), 'click', function () { runAudit(true); });
  on($('clear-all'), 'click', function () {
    FIELDS.forEach(function (f) { $('in-' + f).value = ''; updateMeta(f); });
    state.report = null;
    state.bundleFiles = [];
    $('report').hidden = true;
    $('secret-banner').hidden = true;
    switchTab('claude');
    window.scrollTo(0, 0);
  });
  on($('new-intake'), 'click', function () {
    switchTab('claude');
    $('intake').scrollIntoView({ block: 'start' });
  });
  on($('print-btn'), 'click', function () { window.print(); });

  /* ───────────────────────────────────────────── report rendering */
  function itemById(rep, id) {
    for (var i = 0; i < rep.items.length; i++) if (rep.items[i].id === id) return rep.items[i];
    return null;
  }
  function isRealFinding(f) { return f.sev !== 'pass' && f.sev !== 'info'; }
  function tickSymbol(state) { return state === 'pass' ? '✓' : (state === 'fail' ? '✗' : '?'); }
  function ticksHtml(it) {
    if (!it || !it.ticks || !it.ticks.length) return '';
    var out = '<span class="ticks" aria-label="sandbox checks">';
    it.ticks.forEach(function (t) {
      out += '<span class="tick tick-' + esc(t.state) + '" data-tick="' + esc(t.key) + '" data-state="' + esc(t.state) + '" title="' + esc(t.label + ': ' + t.state + (t.detail ? ' — ' + t.detail : '')) + '">' +
        esc(t.label) + ' ' + tickSymbol(t.state) + '</span>';
    });
    return out + '</span>';
  }
  function tickDetailsHtml(it) {
    if (!it || !it.ticks || !it.ticks.length) return '';
    return '<p class="tick-details mono small dim">' + it.ticks.map(function (t) {
      return esc(t.label) + ': ' + esc(t.state) + (t.detail ? ' — ' + esc(t.detail) : '');
    }).join(' · ') + '</p>';
  }

  function riskCardHtml(it, rank) {
    var first = null;
    it.findings.forEach(function (f) { if (!first && isRealFinding(f)) first = f; });
    if (!first) first = it.findings[0] || null;
    var ev = '', shown = 0;
    it.findings.forEach(function (f) {
      if (shown >= 3 || !isRealFinding(f)) return;
      shown++;
      ev += '<div class="ev-line"><span class="ev-file">' + esc(f.file) + (f.line ? ':' + f.line : '') + '</span>' +
        '<span class="ev-snip">' + esc(f.snippet || f.title) + '</span></div>';
    });
    return '<article class="risk-card" data-item="' + esc(it.id) + '">' +
      '<div class="risk-head">' +
        '<span class="risk-rank mono">RISK ' + rank + '</span>' +
        '<h3 class="risk-title">' + esc(it.title) + '</h3>' +
        '<span class="risk-lost mono">−' + it.lost + ' pts · ' + it.score + '/' + it.max + '</span>' +
      '</div>' +
      '<p class="risk-impact">' + esc(first ? first.impact : it.summary) + '</p>' +
      (it.ticks ? '<div class="tick-row">' + ticksHtml(it) + '</div>' : '') +
      (ev ? '<div class="risk-evidence">' + ev + '</div>' : '') +
      (first && first.fix ? '<p class="risk-fix"><b>FIX</b>' + esc(first.fix) + '</p>' : '') +
      '<p class="risk-basis">BASIS: ' + esc(it.evidence) + ' — <a href="' + esc(it.url) + '" target="_blank" rel="noopener">official source</a></p>' +
      '</article>';
  }

  function detailHtml(it) {
    var fhtml = '';
    it.findings.forEach(function (f) {
      var ev = '';
      if (f.file && f.file !== '—') {
        ev = '<p class="finding-ev"><span class="ev-file">' + esc(f.file) + (f.line ? ':' + f.line : '') + '</span>' +
          esc(f.snippet || '(no line snippet)') + '</p>';
      } else if (f.snippet) {
        ev = '<p class="finding-ev">' + esc(f.snippet) + '</p>';
      }
      fhtml += '<div class="finding sev-' + esc(f.sev) + '">' +
        '<div class="finding-head"><span class="sev sev-' + esc(f.sev) + '">' + esc(f.sev) + '</span>' +
        '<p class="finding-title">' + esc(f.title) + '</p></div>' +
        '<p class="finding-impact">' + esc(f.impact) + '</p>' + ev +
        (f.fix ? '<p class="finding-fix"><b>FIX</b>' + esc(f.fix) + '</p>' : '') +
        '</div>';
    });
    return '<article class="item-detail" id="detail-' + esc(it.id) + '" data-item="' + esc(it.id) + '">' +
      '<div class="detail-head"><h3 class="detail-title">' + pad2(it.n) + '. ' + esc(it.title) + '</h3>' +
      '<span class="detail-score mono"><b>' + it.score + '</b>/' + it.max + '</span></div>' +
      '<p class="detail-summary">' + esc(it.summary) + '</p>' + (it.ticks ? '<div class="tick-row">' + ticksHtml(it) + '</div>' + tickDetailsHtml(it) : '') + fhtml +
      '<p class="basis">BASIS: ' + esc(it.evidence) + ' — <a href="' + esc(it.url) + '" target="_blank" rel="noopener">source</a></p>' +
      '</article>';
  }

  function render() {
    var rep = state.report;
    if (!rep) return;
    var unlocked = !!state.unlocked;
    var input = getInput();

    $('case-no').textContent = rep.caseNo;
    var present = rep.meta.files.filter(function (f) { return f.present; });
    $('case-meta').textContent = present.map(function (f) { return f.label + ' (' + f.lines + 'L)'; }).join(' · ') || 'no files';

    $('score-num').textContent = String(rep.score);
    $('grade-letter').textContent = rep.grade;
    $('grade-letter').className = 'grade-letter ' + ((rep.grade === 'A' || rep.grade === 'B') ? 'is-ok' : 'is-bad');
    $('grade-label').textContent = verdictLine(rep);
    var gw = $('gap-warning');
    if (gw) {
      if (rep.criticalWarning) { gw.textContent = rep.criticalWarning; gw.hidden = false; }
      else { gw.textContent = ''; gw.hidden = true; }
    }
    var bar = $('score-bar');
    bar.style.width = Math.max(0, Math.min(100, rep.score)) + '%';
    bar.className = (rep.score >= 90 && !rep.gradeCapped) ? 'is-ok' : '';

    var riskItems = rep.risks.map(function (id) { return itemById(rep, id); }).filter(Boolean);
    var top = riskItems[0] || null;
    if (top) {
      var tf = null;
      top.findings.forEach(function (f) { if (!tf && isRealFinding(f)) tf = f; });
      $('top-risk-title').textContent = top.title;
      $('top-risk-sub').textContent = '−' + top.lost + ' pts' + (tf ? ' · ' + tf.title : '');
    } else {
      $('top-risk-title').textContent = 'No deductions';
      $('top-risk-sub').textContent = 'all 10 checks passed';
    }
    $('surface-read').textContent = present.length + '/4 inputs · ' + rep.meta.totalChars.toLocaleString() + ' chars';
    $('surface-read2').textContent = (rep.meta.settingsParsed ? 'settings.json parsed' : (rep.meta.settingsError ? 'settings.json invalid JSON' : 'settings.json missing')) +
      ' · ' + (rep.meta.secretCount ? rep.meta.secretCount + ' secret pattern' + (rep.meta.secretCount > 1 ? 's' : '') + ' masked' : 'no secret patterns');

    /* top 3 risks */
    $('risks-scope').textContent = unlocked ? '· full report unlocked' : '· free preview';
    var risksHtml = '';
    riskItems.forEach(function (it, i) { risksHtml += riskCardHtml(it, i + 1); });
    $('risks').innerHTML = risksHtml;
    $('risks-empty').hidden = riskItems.length > 0;

    /* quick fixes */
    var qf = '';
    rep.quickFixes.slice(0, 3).forEach(function (q) {
      qf += '<li><div class="qf-body">' +
        '<p class="qf-loc">' + esc(q.file) + (q.line ? ':' + q.line : '') + ' · ' + esc(q.itemTitle) + '</p>' +
        (q.snippet ? '<pre class="qf-snip">' + esc(q.snippet) + '</pre>' : '') +
        '<p class="qf-fix">' + esc(q.fix) + '</p></div></li>';
    });
    $('quick-fixes').innerHTML = qf;
    $('quick-fixes').hidden = rep.quickFixes.length === 0;
    $('quick-fixes-empty').hidden = rep.quickFixes.length > 0;

    /* ledger */
    var rows = '';
    rep.items.forEach(function (it) {
      var inRisks = rep.risks.indexOf(it.id) !== -1;
      var locked = !unlocked && it.lost > 0 && !inRisks;
      var status = it.status || (it.score === it.max ? 'PASS' : (it.score === 0 ? 'FAIL' : 'PARTIAL'));
      var scls = 'st-' + status.toLowerCase();
      rows += '<tr class="row' + (locked ? ' locked' : '') + '" data-item="' + esc(it.id) + '" data-locked="' + (locked ? '1' : '0') + '" data-status="' + esc(status) + '">' +
        '<td class="c-n">' + pad2(it.n) + '</td>' +
        '<td class="c-item">' + esc(it.title) + (locked ? '<span class="lock">LOCKED</span>' : '') + '</td>' +
        '<td class="c-status ' + scls + '">' + status + '</td>' +
        '<td class="c-score"><span class="score-val">' + (locked ? '—' : it.score + '/' + it.max) + '</span>' +
          (locked || !it.ticks ? '' : ticksHtml(it)) + '</td>' +
        '<td class="c-sum">' + (locked ? 'Unlock to see the finding and the fix.' : esc(it.summary)) + '</td>' +
        '</tr>';
    });
    $('ledger-body').innerHTML = rows;
    Array.prototype.forEach.call($('ledger-body').querySelectorAll('tr.row'), function (tr) {
      on(tr, 'click', function () {
        if (tr.getAttribute('data-locked') === '1') { openGate(); return; }
        var id = tr.getAttribute('data-item');
        var target = state.unlocked ? $('detail-' + id) : document.querySelector('.risk-card[data-item="' + id + '"]');
        if (target) target.scrollIntoView({ block: 'center' });
      });
    });

    /* lock gate */
    $('locked-gate').hidden = unlocked;

    /* full details (unlocked only) */
    var details = $('item-details');
    if (unlocked) {
      var d = '<div class="block-head"><p class="label">FULL 10-POINT REPORT</p><p class="mono small dim">every finding, line reference and fix</p></div>';
      rep.items.forEach(function (it) { d += detailHtml(it); });
      details.innerHTML = d;
      details.hidden = false;
    } else {
      details.innerHTML = '';
      details.hidden = true;
    }

    /* bundle (unlocked only) */
    var bundle = $('bundle-block');
    if (unlocked) {
      var files = window.SetupAutopsy.buildPatchFiles(input, rep);
      state.bundleFiles = files;
      var list = '';
      files.forEach(function (f) {
        list += '<li><span class="bundle-path">' + esc(f.path) + '</span>' +
          '<span class="bundle-desc">' + esc(BUNDLE_DESC[f.path] || '') + ' <span class="dim mono">(' + f.content.length.toLocaleString() + ' chars)</span></span></li>';
      });
      $('bundle-list').innerHTML = list;
      $('bundle-note').textContent = 'Merge .claude/settings.patch.json into your settings.json after backing it up (README-APPLY.md starts with the cp backup commands and a diff check). autoMode is read only from ~/.claude/settings.json — copy that block there too. Allow lists and other array keys are unioned across scopes, not replaced — check both user and project files.';
      bundle.hidden = false;
    } else {
      $('bundle-list').innerHTML = '';
      bundle.hidden = true;
    }

    /* card preview / buttons */
    $('preview-card-btn').hidden = unlocked;
    $('card-btn').hidden = !unlocked;
    $('card-preview-block').hidden = unlocked;
    if (!unlocked) drawPreviewCanvas();
  }

  function drawPreviewCanvas() {
    var cv = $('card-preview');
    if (!cv || !state.report) return;
    var full = buildCard(1280, 720, { watermark: true });
    var ctx = cv.getContext('2d');
    ctx.clearRect(0, 0, cv.width, cv.height);
    ctx.drawImage(full, 0, 0, cv.width, cv.height);
  }

  /* ───────────────────────────────────────────── grade card */
  function buildCard(W, H, opts) {
    opts = opts || {};
    var rep = state.report || window.SetupAutopsy.audit(getInput());
    var watermark = opts.watermark === true;
    var W1 = W || 1600, H1 = H || 900;
    var S = W1 / 1600;
    var cv = document.createElement('canvas');
    cv.width = W1; cv.height = H1;
    var x = cv.getContext('2d');
    var paper = '#f2efe9', ink = '#16181a', ink2 = '#474b4f', dim = '#7b7871', rule = '#cdc7ba', rule2 = '#e2ddd2', accent = '#a63a2a', ok = '#2f5d46';
    var mono = 'ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace';
    var sans = '"Helvetica Neue", Helvetica, Arial, "Apple SD Gothic Neo", sans-serif';
    var M = Math.round(72 * S);

    x.fillStyle = paper; x.fillRect(0, 0, W1, H1);

    /* masthead */
    x.fillStyle = ink; x.font = '600 ' + Math.round(20 * S) + 'px ' + mono;
    x.fillText('AGENT SETUP AUTOPSY', M, Math.round(74 * S));
    x.fillStyle = dim; x.font = Math.round(15 * S) + 'px ' + mono;
    x.fillText('SETUP GRADE REPORT  ·  ' + rep.caseNo, M + Math.round(310 * S), Math.round(74 * S));
    x.textAlign = 'right';
    x.fillText('2026-12-20', W1 - M, Math.round(74 * S));
    x.textAlign = 'left';
    x.fillStyle = rule; x.fillRect(M, Math.round(98 * S), W1 - 2 * M, Math.round(2 * S));

    /* big grade + score */
    var gy = Math.round(278 * S);
    x.fillStyle = (rep.grade === 'A' || rep.grade === 'B') ? ok : accent;
    x.font = '600 ' + Math.round(190 * S) + 'px ' + mono;
    x.fillText(rep.grade, M, gy);
    var gw = x.measureText(rep.grade).width;
    x.fillStyle = ink;
    x.font = '500 ' + Math.round(136 * S) + 'px ' + mono;
    x.fillText(String(rep.score), M + gw + Math.round(46 * S), gy - Math.round(6 * S));
    var sw = x.measureText(String(rep.score)).width;
    x.fillStyle = dim;
    x.font = Math.round(28 * S) + 'px ' + mono;
    x.fillText('/100', M + gw + Math.round(62 * S) + sw, gy - Math.round(6 * S));
    x.fillStyle = ink2;
    x.font = '400 ' + Math.round(28 * S) + 'px ' + sans;
    var cardVerdict = cardVerdictLine(rep);
    var leftColW = Math.round(690 * S);
    var cardBase = cardVerdict, cardCap = '';
    if (rep.capSummary && cardVerdict.slice(-rep.capSummary.length) === rep.capSummary) {
      cardBase = cardVerdict.slice(0, cardVerdict.length - rep.capSummary.length - 3); /* drop " — " */
      cardCap = rep.capSummary;
    }
    var extraY = 0;
    if (cardCap && x.measureText(cardVerdict).width > leftColW) {
      /* Capped and too wide for the left column: final verdict on line 1, the cap summary
         (the same engine capSummary string) on its own accent line — keeps the headline
         from running into the 10-point ledger column. */
      x.fillText(cardBase, M, gy + Math.round(56 * S), leftColW);
      x.fillStyle = accent;
      x.font = '600 ' + Math.round(25 * S) + 'px ' + sans;
      x.fillText(cardCap, M, gy + Math.round(92 * S), leftColW);
      extraY = Math.round(36 * S);
    } else {
      x.fillText(cardVerdict, M, gy + Math.round(56 * S), W1 - 2 * M);
    }
    x.fillStyle = dim;
    x.font = Math.round(14 * S) + 'px ' + mono;
    x.fillText('Anthropic 2026-12-16 best-practice reset + 2026 config supply-chain CVEs', M, gy + Math.round(90 * S) + extraY);
    if (rep.criticalWarning) {
      x.fillStyle = accent; x.font = '600 ' + Math.round(19 * S) + 'px ' + mono;
      var cw = rep.criticalWarning.length > 78 ? rep.criticalWarning.slice(0, 75) + '…' : rep.criticalWarning;
      x.fillText(cw, M, gy + Math.round(126 * S) + extraY);
    }

    /* 10-point ledger bars */
    var bx = Math.round(790 * S), by = Math.round(170 * S), bw = Math.round(740 * S);
    x.fillStyle = dim; x.font = Math.round(13 * S) + 'px ' + mono;
    x.fillText('10-POINT LEDGER', bx, by - Math.round(22 * S));
    rep.items.forEach(function (it, i) {
      var yy = by + i * Math.round(45 * S);
      x.fillStyle = ink; x.font = Math.round(15 * S) + 'px ' + mono;
      x.fillText(pad2(it.n) + '  ' + it.short, bx, yy);
      var barX = bx + Math.round(310 * S), barW = Math.round(310 * S);
      x.fillStyle = rule2; x.fillRect(barX, yy - Math.round(12 * S), barW, Math.round(9 * S));
      x.fillStyle = it.lost > 0 ? accent : ink;
      x.fillRect(barX, yy - Math.round(12 * S), Math.round(barW * (it.score / it.max)), Math.round(9 * S));
      x.fillStyle = it.lost > 0 ? accent : dim;
      x.font = Math.round(13 * S) + 'px ' + mono;
      x.textAlign = 'right';
      x.fillText(it.score + '/' + it.max, bx + bw, yy);
      x.textAlign = 'left';
    });

    /* top risks strip */
    var ry = Math.round(700 * S);
    x.fillStyle = rule; x.fillRect(M, ry - Math.round(40 * S), W1 - 2 * M, Math.round(1.5 * S));
    x.fillStyle = dim; x.font = Math.round(13 * S) + 'px ' + mono;
    x.fillText('TOP RISKS', M, ry - Math.round(12 * S));
    var riskItems = rep.risks.map(function (id) {
      for (var i = 0; i < rep.items.length; i++) if (rep.items[i].id === id) return rep.items[i];
      return null;
    }).filter(Boolean);
    if (!riskItems.length) {
      x.fillStyle = ok; x.font = '400 ' + Math.round(24 * S) + 'px ' + sans;
      x.fillText('No deductions — all 10 checks passed.', M, ry + Math.round(32 * S));
    } else {
      riskItems.forEach(function (it, i) {
        var yy = ry + Math.round(26 * S) + i * Math.round(34 * S);
        var f = null;
        it.findings.forEach(function (ff) { if (!f && isRealFinding(ff)) f = ff; });
        var sub = f ? f.title : it.summary;
        if (sub.length > 64) sub = sub.slice(0, 61) + '…';
        x.fillStyle = ink; x.font = Math.round(17 * S) + 'px ' + mono;
        x.fillText((i + 1) + '  ' + it.title + '  ·  ' + sub + '  (−' + it.lost + ')', M, yy);
      });
    }

    /* footer */
    x.fillStyle = rule; x.fillRect(M, H1 - Math.round(66 * S), W1 - 2 * M, Math.round(1.5 * S));
    x.fillStyle = dim; x.font = Math.round(13 * S) + 'px ' + mono;
    x.fillText('Audited locally in the browser. Nothing was uploaded.', M, H1 - Math.round(32 * S));
    x.textAlign = 'right'; x.fillStyle = ink2; x.font = Math.round(14 * S) + 'px ' + mono;
    x.fillText('agentacc12345-web.github.io/setup-autopsy/', W1 - M, H1 - Math.round(32 * S));
    x.textAlign = 'left';

    /* watermark (free preview) */
    if (watermark) {
      x.save();
      x.globalAlpha = 0.14;
      x.fillStyle = accent;
      x.translate(W1 / 2, H1 / 2);
      x.rotate(-Math.PI / 9.5);
      x.font = '700 ' + Math.round(58 * S) + 'px ' + mono;
      x.textAlign = 'center';
      for (var k = -1; k <= 1; k++) x.fillText('FREE PREVIEW · UNLOCK FULL CARD — $5 USDC ON BASE', 0, k * Math.round(230 * S));
      x.restore();
    }
    return cv;
  }

  function downloadDataUrl(dataUrl, name) {
    var a = document.createElement('a');
    a.href = dataUrl; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
  }
  function downloadBytes(bytes, name, mime) {
    var blob = new Blob([bytes], { type: mime || 'application/octet-stream' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
  }

  on($('preview-card-btn'), 'click', function () {
    if (!state.report) return;
    var cv = buildCard(1280, 720, { watermark: true });
    downloadDataUrl(cv.toDataURL('image/png'), 'agent-setup-autopsy-' + state.report.caseNo.toLowerCase() + '-preview.png');
    toast('Watermarked preview card downloaded.');
  });
  on($('card-btn'), 'click', function () {
    if (!state.report) return;
    var cv = buildCard(1600, 900, { watermark: false });
    downloadDataUrl(cv.toDataURL('image/png'), 'agent-setup-autopsy-' + state.report.caseNo.toLowerCase() + '-card.png');
    toast('Grade card downloaded (1600×900, no watermark).');
  });
  on($('zip-btn'), 'click', function () {
    if (!state.report) return;
    var files = window.SetupAutopsy.buildPatchFiles(getInput(), state.report);
    state.bundleFiles = files;
    var bytes = window.SetupAutopsyZip.createZip(files);
    downloadBytes(bytes, 'agent-setup-autopsy-' + state.report.caseNo.toLowerCase() + '.zip', 'application/zip');
    toast('Patch bundle downloaded — 8 files.');
  });

  /* ───────────────────────────────────────────── unlock / payment */
  function loadUnlock() {
    try {
      var raw = localStorage.getItem(LS_UNLOCK);
      if (!raw) return null;
      var rec = JSON.parse(raw);
      if (rec && rec.hash && rec.amount >= PRICE_USDC) return rec;
    } catch (e) {}
    return null;
  }
  function saveUnlock(rec) {
    try { localStorage.setItem(LS_UNLOCK, JSON.stringify(rec)); } catch (e) {}
  }
  function openGate() {
    $('gate').hidden = false;
    $('gate-backdrop').hidden = false;
    document.body.style.overflow = 'hidden';
  }
  function closeGate() {
    $('gate').hidden = true;
    $('gate-backdrop').hidden = true;
    document.body.style.overflow = '';
  }
  on($('gate-close'), 'click', closeGate);
  on($('gate-backdrop'), 'click', closeGate);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeGate(); });
  on($('unlock-btn'), 'click', openGate);

  on($('copy-addr'), 'click', function () {
    (navigator.clipboard ? navigator.clipboard.writeText(USDC_ADDR) : Promise.reject())
      .then(function () { toast('Address copied.'); })
      .catch(function () { toast(USDC_ADDR); });
  });
  (function initWallet() {
    var a = $('open-wallet');
    var url = location.href.split('#')[0].split('?')[0];
    a.href = 'https://go.cb-w.com/dapp?cb_url=' + encodeURIComponent(url);
    var e = $('pay-eip681');
    if (e) e.href = 'ethereum:' + USDC_CONTRACT + '@8453/transfer?address=' + USDC_ADDR + '&uint256=' + (PRICE_USDC * 1e6);
    $('pay-qr').src = 'qr.svg';
  })();

  /* shared across every product on this origin — one tx hash unlocks one product */
  function readUsedTx() {
    try {
      var raw = localStorage.getItem(LS_USED_TX);
      var map = raw ? JSON.parse(raw) : {};
      return (map && typeof map === 'object' && !Array.isArray(map)) ? map : {};
    } catch (e) { return {}; }
  }
  function writeUsedTx(map) { try { localStorage.setItem(LS_USED_TX, JSON.stringify(map)); } catch (e) {} }
  function otherProductFor(hash) {
    var rec = readUsedTx()[String(hash || '').toLowerCase()];
    if (rec && rec.product && rec.product !== PRODUCT_ID) return rec.product;
    return null;
  }
  function recordUsedTx(hash) {
    var h = String(hash || '').toLowerCase();
    var map = readUsedTx();
    if (map[h] && map[h].product && map[h].product !== PRODUCT_ID) return map[h].product;
    map[h] = { product: PRODUCT_ID, unlockedAt: new Date().toISOString() };
    writeUsedTx(map);
    return null;
  }
  function alreadyUsedText(other) {
    return 'This transaction hash was already used to unlock ' + other + ' in this browser. Each product requires its own payment.';
  }

  function pad32(hex) { return hex.toLowerCase().replace(/^0x/, '').padStart(64, '0'); }
  function rpcOne(url, method, params) {
    var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = ctrl ? setTimeout(function () { ctrl.abort(); }, 12000) : null;
    return fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: method, params: params || [] }),
      signal: ctrl ? ctrl.signal : undefined
    }).then(function (r) {
      if (r.status === 403) throw new Error('http-403');
      if (!r.ok) throw new Error('http-' + r.status);
      return r.json();
    }).then(function (j) {
      if (j.error) throw new Error(j.error.message || 'rpc-error');
      return j.result;
    }).then(function (res) { if (timer) clearTimeout(timer); return res; },
            function (err) { if (timer) clearTimeout(timer); throw err; });
  }
  /* Returns { result } on a response, { archived: true } when every endpoint that
     answered was archive-gated (HTTP 403), rejects only when no RPC answered at all. */
  function rpc(method, params) {
    var i = 0, saw403 = false, lastErr = null;
    function attempt() {
      if (i >= RPC_URLS.length) {
        if (saw403) return Promise.resolve({ archived: true });
        var e = new Error('all-rpc-failed'); e.last = lastErr;
        return Promise.reject(e);
      }
      return rpcOne(RPC_URLS[i++], method, params).then(function (res) {
        return { result: res };
      }, function (err) {
        if (err && err.message === 'http-403') saw403 = true; else lastErr = err;
        return attempt();
      });
    }
    return attempt();
  }

  function verifyTransfer(txHash) {
    var want = BigInt(Math.round(PRICE_USDC * 1e6));
    return rpc('eth_getTransactionReceipt', [txHash]).then(function (out) {
      if (out.archived) return { state: 'notfound' };
      var rc = out.result;
      if (!rc) return { state: 'notfound' };
      if (rc.status !== '0x1') return { state: 'reverted' };
      var to = pad32(USDC_ADDR), contract = USDC_CONTRACT.toLowerCase();
      var total = BigInt(0), hits = 0;
      (rc.logs || []).forEach(function (log) {
        if ((log.address || '').toLowerCase() !== contract) return;
        if ((log.topics || [])[0] !== TRANSFER_TOPIC) return;
        if (!log.topics[2] || log.topics[2].toLowerCase() !== '0x' + to) return;
        try { total += BigInt(log.data); hits++; } catch (e) {}
      });
      var amount = Number(total) / 1e6;
      return {
        state: total >= want ? 'ok' : 'short', amount: amount, hits: hits,
        block: parseInt(rc.blockNumber, 16), from: rc.from
      };
    });
  }

  function setPayStatus(kind, text) {
    var el = $('pay-status');
    el.className = 'pay-status mono small ' + (kind || '');
    el.textContent = text || '';
  }

  on($('verify'), 'click', function () {
    var raw = ($('tx').value || '').trim();
    if (!raw) return setPayStatus('err', 'Paste the transaction hash from your wallet.');
    if (!/^0x[0-9a-fA-F]{64}$/.test(raw)) return setPayStatus('err', 'That is not a transaction hash (0x + 64 hex).');
    var other = otherProductFor(raw);
    if (other) return setPayStatus('err', alreadyUsedText(other));
    var btn = $('verify');
    btn.disabled = true;
    setPayStatus('', 'Checking Base…');
    verifyTransfer(raw).then(function (res) {
      btn.disabled = false;
      if (res.state === 'notfound') return setPayStatus('err', NOT_FOUND_MSG);
      if (res.state === 'reverted') return setPayStatus('err', 'That transaction reverted on-chain. No USDC moved; nothing was charged.');
      if (res.state === 'short') {
        return setPayStatus('err', 'No USDC transfer of 5 or more to the report address in that transaction' +
          (res.hits ? ' (' + res.amount + ' USDC found)' : '') + '.');
      }
      var other2 = otherProductFor(raw);
      if (other2) return setPayStatus('err', alreadyUsedText(other2));
      var rec = { hash: raw, amount: res.amount, block: res.block, ts: Date.now(), from: res.from };
      saveUnlock(rec);
      recordUsedTx(raw);
      state.unlocked = rec;
      setPayStatus('ok', 'Verified — ' + res.amount + ' USDC at block ' + res.block + '. Full report unlocked.');
      setTimeout(function () {
        closeGate();
        render();
        toast('Full report unlocked in this browser.');
      }, 900);
    }).catch(function (err) {
      btn.disabled = false;
      setPayStatus('err', RPC_FAIL_MSG);
    });
  });

  /* exposed for the headless UI test */
  window.__verdictLines = function (rep) {
    return { ui: verdictLine(rep), card: cardVerdictLine(rep) };
  };
  window.__buildCard = function (W, H, opts) {
    var o = { watermark: false };
    if (opts) { if (opts.watermark !== undefined) o.watermark = opts.watermark; }
    return buildCard(W || 1600, H || 900, o);
  };
  window.__mockUnlock = function () {
    var hash = '0x' + 'ab'.repeat(32);
    var rec = { hash: hash, amount: 5, block: 1, ts: Date.now(), from: '0xmock' };
    saveUnlock(rec); recordUsedTx(hash); state.unlocked = rec; render();
  };
  window.__getBundleFiles = function () {
    return window.SetupAutopsy.buildPatchFiles(getInput(), state.report);
  };
  window.__state = state;

  /* boot */
  state.unlocked = loadUnlock();
  if (state.unlocked && state.unlocked.hash) {
    var bootHash = String(state.unlocked.hash).toLowerCase();
    if (!readUsedTx()[bootHash]) recordUsedTx(bootHash);
  }
})();
