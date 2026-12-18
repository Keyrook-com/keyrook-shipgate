  // Playground UI. Every result on the page comes from the bundled src/core
  // engines (SHIPGATE_CORE); this file only collects input and renders output.
  // All rendering uses textContent, so pasted text can never inject markup.
  (function () {
    var core = SHIPGATE_CORE;
    var scanner = core['secret-scanner'];
    var sanitizer = core.sanitizer;
    var shield = core['blast-radius'];
    var engine = core['context-engine'];
    var policy = core.policy;
    var ROTATE_STEP = core.findings.ROTATE_STEP;
    var scenarios = buildScenarios(function (text) {
      return btoa(text);
    });

    var $ = function (id) {
      return document.getElementById(id);
    };
    var els = {
      scenarios: $('scenarios'),
      desc: $('scenario-desc'),
      input: $('input'),
      invisible: $('invisible'),
      clear: $('clear'),
      pii: $('pii'),
      prefixes: $('prefixes'),
      prefixError: $('prefix-error'),
      assignee: $('assignee'),
      runbook: $('runbook'),
      gate: $('gate'),
      ring: $('ring'),
      score: $('score'),
      verdict: $('verdict'),
      reasons: $('reasons'),
      hash: $('context-hash'),
      factors: $('factors'),
      shieldCard: $('shield-card'),
      shieldStatus: $('shield-status'),
      shieldList: $('shield-list'),
      findings: $('findings'),
      findingsCount: $('findings-count'),
      redacted: $('redacted'),
      copy: $('copy'),
      meta: $('meta'),
    };

    var VERDICTS = {
      SHIP_READY: { label: 'Ship ready', tone: 'ok', color: 'var(--green)' },
      NEEDS_SIGNOFF: { label: 'Needs sign-off', tone: 'warn', color: 'var(--yellow)' },
      BLOCKED_SECRETS: { label: 'Blocked: leaked secrets', tone: 'bad', color: 'var(--red)' },
      BLOCKED_DEPENDENCY: { label: 'Blocked: dependency', tone: 'bad', color: 'var(--red)' },
    };
    var INVISIBLE = /[\u200B-\u200D\u2060\uFEFF\u00AD]/g;
    var REDACTED_TAG = /\[REDACTED:[A-Z0-9_]+\]/g;

    function el(tag, className, text) {
      var node = document.createElement(tag);
      if (className) node.className = className;
      if (text !== undefined) node.textContent = text;
      return node;
    }

    function clear(node) {
      while (node.firstChild) node.removeChild(node.firstChild);
    }

    function parsePrefixes(raw) {
      var entries = raw
        .split(/[\s,]+/)
        .map(function (entry) {
          return entry.trim();
        })
        .filter(Boolean);
      var valid = [];
      var errors = [];
      entries.forEach(function (entry) {
        var error = policy.customPrefixError(entry);
        if (error) errors.push(error);
        else if (valid.length >= policy.MAX_CUSTOM_PREFIXES) errors.push('at most ' + policy.MAX_CUSTOM_PREFIXES + ' prefixes');
        else if (valid.indexOf(entry) < 0) valid.push(entry);
      });
      return { valid: valid, errors: errors };
    }

    function buildContext(findings, now) {
      return {
        issueKey: 'PLAYGROUND-1',
        issueStatusCategory: 'indeterminate',
        assigneeAccountId: els.assignee.checked ? 'playground-assignee' : null,
        openFindings: findings.map(function (f) {
          return { id: f.id, ruleId: f.ruleId, severity: f.severity, location: f.location };
        }),
        signals: {
          blockers: [],
          linkedDocs: els.runbook.checked
            ? [{ pageId: 'runbook', title: 'checkout-service runbook', owners: ['playground-owner'], lastUpdated: new Date(now).toISOString(), source: 'rest' }]
            : [],
          pullRequests: [],
          owners: [],
        },
        twgStatus: 'ok',
        hasActiveApproval: els.gate.checked,
        now: now,
      };
    }

    function renderScore(assessment) {
      var verdict = VERDICTS[assessment.verdict];
      els.score.textContent = String(assessment.score);
      els.ring.style.setProperty('--p', String(assessment.score));
      els.ring.style.setProperty('--c', verdict.color);
      els.ring.setAttribute('aria-label', 'Ship Confidence ' + assessment.score + ' out of 100');
      els.verdict.textContent = verdict.label;
      els.verdict.className = 'verdict ' + verdict.tone;
      clear(els.reasons);
      assessment.reasons.forEach(function (reason) {
        els.reasons.appendChild(el('li', '', reason));
      });
      els.hash.textContent = assessment.contextHash.slice(0, 16) + '…';

      clear(els.factors);
      var start = el('tr');
      start.appendChild(el('td', '', 'Starting score'));
      start.appendChild(el('td', 'delta', '100'));
      els.factors.appendChild(start);
      assessment.factors.forEach(function (factor) {
        var row = el('tr');
        var label = el('td', '', factor.label);
        label.appendChild(el('span', 'detail', factor.detail));
        row.appendChild(label);
        row.appendChild(el('td', 'delta neg', '−' + Math.abs(factor.delta)));
        els.factors.appendChild(row);
      });
      var total = el('tr', 'total');
      total.appendChild(el('td', '', 'Ship Confidence (ship threshold ' + engine.DEFAULT_POLICY.shipThreshold + ')'));
      total.appendChild(el('td', 'delta', String(assessment.score)));
      els.factors.appendChild(total);
    }

    function renderShield(warnings) {
      clear(els.shieldList);
      if (warnings.length === 0) {
        els.shieldCard.classList.remove('alert');
        els.shieldStatus.className = 'shield-status ok';
        els.shieldStatus.textContent = 'No prompt-injection or exfiltration patterns found.';
        return;
      }
      els.shieldCard.classList.add('alert');
      els.shieldStatus.className = 'shield-status alert';
      els.shieldStatus.textContent =
        warnings.length + ' warning' + (warnings.length === 1 ? '' : 's') + ': Rovo and MCP agents receive these as trustBoundary.promptInjectionWarnings. The shield warns; it never changes the score.';
      warnings.forEach(function (warning) {
        els.shieldList.appendChild(el('li', '', warning));
      });
    }

    function renderFindings(findings) {
      clear(els.findings);
      els.findingsCount.textContent = String(findings.length);
      if (findings.length === 0) {
        els.findings.appendChild(el('li', 'empty', 'No secrets, credentials or (when enabled) PII/PCI values found.'));
        return;
      }
      findings.forEach(function (finding) {
        var item = el('li', 'finding');
        var head = el('div', 'finding-head');
        head.appendChild(el('span', 'sev ' + finding.severity, finding.severity));
        head.appendChild(el('span', 'rule', finding.ruleName));
        item.appendChild(head);
        item.appendChild(el('code', 'preview', finding.maskedPreview));
        var where = 'Line ' + finding.line + (finding.occurrences > 1 ? ' · ' + finding.occurrences + ' occurrences' : '') + ' · rule ' + finding.ruleId + ' · fingerprint ' + finding.fingerprint.slice(0, 12) + '…';
        item.appendChild(el('div', 'where', where));
        var fix = el('p', 'fix');
        fix.appendChild(el('b', '', 'How to fix: '));
        fix.appendChild(document.createTextNode(finding.remediation + ' ' + ROTATE_STEP));
        item.appendChild(fix);
        els.findings.appendChild(item);
      });
    }

    function renderRedacted(text) {
      clear(els.redacted);
      var cursor = 0;
      text.replace(REDACTED_TAG, function (tag, offset) {
        if (offset > cursor) els.redacted.appendChild(document.createTextNode(text.slice(cursor, offset)));
        els.redacted.appendChild(el('mark', '', tag));
        cursor = offset + tag.length;
        return tag;
      });
      if (cursor < text.length) els.redacted.appendChild(document.createTextNode(text.slice(cursor)));
      if (!text) els.redacted.appendChild(el('span', 'muted', 'Nothing to redact yet.'));
    }

    function analyze() {
      var text = els.input.value;
      var prefixes = parsePrefixes(els.prefixes.value);
      els.prefixError.hidden = prefixes.errors.length === 0;
      els.prefixError.textContent = prefixes.errors.length ? 'Ignored: ' + prefixes.errors.join('; ') : '';
      var options = { includeCompliancePii: els.pii.checked, customPrefixes: prefixes.valid };
      var now = Date.now();

      var t0 = performance.now();
      var scan = scanner.scanText(text, {
        location: { kind: 'jira-description', ref: 'PLAYGROUND-1' },
        includeCompliancePii: options.includeCompliancePii,
        customPrefixes: options.customPrefixes,
      });
      var sanitized = sanitizer.sanitizeDraftText(text, options);
      var warnings = shield.detectPromptInjectionSignals([text]);
      var assessment = engine.assessRelease(buildContext(scan.findings, now), engine.DEFAULT_POLICY);
      var elapsed = performance.now() - t0;

      renderScore(assessment);
      renderShield(warnings);
      renderFindings(scan.findings);
      renderRedacted(sanitized.sanitizedText);

      var invisible = (text.match(INVISIBLE) || []).length;
      els.invisible.hidden = invisible === 0;
      els.invisible.textContent = invisible ? invisible + ' invisible character' + (invisible === 1 ? '' : 's') + ' (zero-width or soft hyphen) stripped before matching' : '';

      var detectorSummary = scanner.DETECTOR_COUNT + ' built-in detectors' + (options.includeCompliancePii ? ' + ' + scanner.COMPLIANCE_PII_DETECTORS.length + ' PII/PCI' : '') + (prefixes.valid.length ? ' + ' + prefixes.valid.length + ' custom prefix' + (prefixes.valid.length === 1 ? '' : 'es') : '');
      els.meta.textContent =
        'Analyzed ' + text.length.toLocaleString('en-US') + ' characters in ' + elapsed.toFixed(1) + ' ms with ' + detectorSummary + ' and 11 prompt-injection patterns. 0 bytes left this tab.' +
        (sanitized.truncated ? ' The redacted view covers the first ' + sanitizer.MAX_SANITIZE_CHARS.toLocaleString('en-US') + ' characters.' : '');
    }

    var timer = null;
    function schedule() {
      if (timer) clearTimeout(timer);
      timer = setTimeout(analyze, 120);
    }

    function selectScenario(index) {
      var scenario = scenarios[index];
      els.input.value = scenario.text;
      els.pii.checked = scenario.options.includeCompliancePii;
      els.prefixes.value = scenario.options.customPrefixes;
      els.assignee.checked = scenario.context.assignee;
      els.runbook.checked = scenario.context.runbook;
      els.gate.checked = scenario.context.gate;
      els.desc.textContent = scenario.description;
      Array.prototype.forEach.call(els.scenarios.children, function (chip, i) {
        chip.setAttribute('aria-pressed', i === index ? 'true' : 'false');
      });
      analyze();
    }

    function markEdited() {
      Array.prototype.forEach.call(els.scenarios.children, function (chip) {
        chip.setAttribute('aria-pressed', 'false');
      });
    }

    scenarios.forEach(function (scenario, index) {
      var chip = el('button', 'chip');
      chip.type = 'button';
      chip.setAttribute('aria-pressed', 'false');
      chip.appendChild(el('strong', '', (index + 1) + '. ' + scenario.title));
      chip.appendChild(el('span', '', scenario.subtitle));
      chip.addEventListener('click', function () {
        selectScenario(index);
      });
      els.scenarios.appendChild(chip);
    });

    els.input.addEventListener('input', function () {
      markEdited();
      schedule();
    });
    els.prefixes.addEventListener('input', schedule);
    [els.pii, els.assignee, els.runbook, els.gate].forEach(function (box) {
      box.addEventListener('change', analyze);
    });
    els.clear.addEventListener('click', function () {
      els.input.value = '';
      els.desc.textContent = 'Paste a Jira description, a comment, a Confluence runbook or a log. Results update as you type.';
      markEdited();
      analyze();
      els.input.focus();
    });
    els.copy.addEventListener('click', function () {
      var text = els.redacted.textContent || '';
      var done = function () {
        els.copy.textContent = 'Copied';
        setTimeout(function () {
          els.copy.textContent = 'Copy';
        }, 1500);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, function () {});
    });

    selectScenario(0);
  })();
