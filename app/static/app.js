const form = document.getElementById('scan-form');
const statusEl = document.getElementById('status');
const resultsEl = document.getElementById('results');
const btn = document.getElementById('submit-btn');
const VALID_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const VALID_PRIORITIES = ['fix_now', 'fix_soon', 'optional', 'ignore'];

function errorMessage(data) {
  if (!data) return 'unknown error';
  if (typeof data.error === 'string') return data.error;
  if (typeof data.detail === 'string') return data.detail;
  if (Array.isArray(data.detail) && data.detail.length) {
    return data.detail.map(function (d) { return d.msg || 'invalid input'; }).join(', ');
  }
  return 'unknown error';
}

form.addEventListener('submit', async function (e) {
  e.preventDefault();
  if (!document.getElementById('authorized').checked) {
    statusEl.textContent = 'Confirm that you own this site or have explicit permission to test it.';
    return;
  }
  btn.disabled = true;
  resultsEl.innerHTML = '';
  statusEl.textContent = 'Starting scan...';

  const fd = new FormData();
  fd.append('url', document.getElementById('url').value);
  fd.append('mode', document.getElementById('mode').value);
  fd.append('authorized', 'true');

  try {
    const r = await fetch('/api/scan', { method: 'POST', body: fd });
    const data = await r.json().catch(function () { return null; });
    if (!r.ok) {
      statusEl.textContent = 'Error: ' + errorMessage(data);
      btn.disabled = false;
      return;
    }
    statusEl.textContent = 'Scan queued. Waiting for results...';
    pollScan(data.scan_id, 0, 0);
  } catch (err) {
    statusEl.textContent = 'Network error. Check your connection and try again.';
    btn.disabled = false;
  }
});

async function pollScan(scanId, attempts, networkErrors) {
  // About 10 minutes maximum: deep checks, Nuclei up to 300s, AI up to 60s.
  // The old page polled forever if a scan got stuck or the API failed.
  if (attempts >= 300) {
    statusEl.textContent = 'This scan is taking too long. It may still finish on the server, but polling has stopped. Try Passive mode.';
    btn.disabled = false;
    return;
  }
  try {
    const res = await fetch('/api/scan/' + encodeURIComponent(scanId));
    const scan = await res.json().catch(function () { return null; });
    if (!res.ok) {
      statusEl.textContent = 'Error: ' + errorMessage(scan);
      btn.disabled = false;
      return;
    }
    const allFindings = scan.findings || [];
    const serious = allFindings.filter(function (f) {
      return ['critical', 'high', 'medium'].indexOf(safeSeverity(f.severity)) >= 0;
    }).length;
    statusEl.textContent =
      'Status: ' + scan.status +
      ' | Findings: ' + allFindings.length +
      ' (' + serious + ' medium or higher, rest low/info hardening)';

    if (scan.status === 'completed') {
      btn.disabled = false;
      renderFindings(scan.findings || [], scan.ai_enabled, scan.ai_bad_user_summary);
      return;
    }
    if (scan.status === 'failed') {
      btn.disabled = false;
      statusEl.textContent = 'Error: ' + (scan.error || 'The scan failed.');
      renderFindings(scan.findings || [], scan.ai_enabled, scan.ai_bad_user_summary);
      return;
    }
    setTimeout(function () { pollScan(scanId, attempts + 1, 0); }, 2000);
  } catch (err) {
    if (networkErrors >= 5) {
      statusEl.textContent = 'Lost connection while waiting for results.';
      btn.disabled = false;
      return;
    }
    setTimeout(function () { pollScan(scanId, attempts + 1, networkErrors + 1); }, 2000);
  }
}

function safeSeverity(value) {
  const sev = String(value || 'info').toLowerCase();
  return VALID_SEVERITIES.indexOf(sev) >= 0 ? sev : 'info';
}

function safePriority(value) {
  const priority = String(value || '').toLowerCase();
  return VALID_PRIORITIES.indexOf(priority) >= 0 ? priority : '';
}

function renderBadUserSummary(summary, aiEnabled) {
  if (!summary || typeof summary !== 'object') return '';
  const actions = Array.isArray(summary.actions) ? summary.actions.slice(0, 6) : [];
  const fixFirst = Array.isArray(summary.fix_first) ? summary.fix_first.slice(0, 4) : [];
  const source = summary.source === 'ai'
    ? 'AI summary'
    : 'Based on scanner findings';
  let html = '<section class="bad-user-panel">' +
    '<div class="bad-user-head"><h2>What a bad user can do on this app</h2>' +
    '<span class="bad-user-source">' + escapeHtml(source) + '</span></div>';
  if (summary.headline) {
    html += '<p class="bad-user-headline">' + escapeHtml(summary.headline) + '</p>';
  }
  if (actions.length) {
    html += '<ul class="bad-user-list">' + actions.map(function (action) {
      return '<li>' + escapeHtml(action) + '</li>';
    }).join('') + '</ul>';
  } else {
    html += '<p>No clear bad-user action was found from these checks.</p>';
  }
  if (summary.worst_case) {
    html += '<p><strong>Worst case:</strong> ' + escapeHtml(summary.worst_case) + '</p>';
  }
  if (fixFirst.length) {
    html += '<p><strong>Fix first:</strong></p><ol class="bad-user-list">' +
      fixFirst.map(function (fix) { return '<li>' + escapeHtml(fix) + '</li>'; }).join('') +
      '</ol>';
  }
  html += '</section>';
  return html;
}

function badUserActionsHtml(actions) {
  if (!Array.isArray(actions) || !actions.length) return '';
  return '<span class="ai-label">What a bad user can do</span>' +
    '<ul class="bad-user-list">' + actions.slice(0, 4).map(function (action) {
      return '<li>' + escapeHtml(action) + '</li>';
    }).join('') + '</ul>';
}

function renderFindings(findings, aiEnabled, badUserSummary) {
  const summaryHtml = renderBadUserSummary(badUserSummary, aiEnabled);
  if (!findings.length) {
    resultsEl.innerHTML = summaryHtml + '<p>No issues found by the enabled checks.</p>';
    return;
  }
  const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const sorted = findings.slice().sort(function (a, b) {
    return order[safeSeverity(a.severity)] - order[safeSeverity(b.severity)];
  });

  const aiNote = aiEnabled === false
    ? '<p style="color:#92400e;font-size:13px;">AI explanations not configured. Showing bad-user actions based on scanner findings. Set AI_PROVIDER and AI_API_KEY on Render for AI wording.</p>'
    : '';

  resultsEl.innerHTML = summaryHtml + aiNote + sorted.map(function (f) {
    const sev = safeSeverity(f.severity);
    const detail = f.detail || f.name || f.template_id || 'Finding';
    const rem = f.remediation ? '<div class="rem">Fix: ' + escapeHtml(f.remediation) + '</div>' : '';
    const matched = f.matched_at ? '<div class="rem">URL: ' + escapeHtml(f.matched_at) + '</div>' : '';
    const category = f.category ? '<span class="category">' + escapeHtml(String(f.category).replace(/_/g, ' ')) + '</span>' : '';
    const contextBadge = f.context === 'static'
      ? '<span class="category">static page</span>'
      : (f.context === 'low' ? '<span class="category">low sensitivity</span>' : '');
    let refs = '';
    if (Array.isArray(f.reference)) {
      refs = f.reference
        .filter(function (r) { return /^https?:\/\//i.test(String(r)); })
        .slice(0, 3)
        .map(function (r) {
          const safe = escapeHtml(r);
          return '<div class="rem">Reference: <a href="' + safe + '" target="_blank" rel="noopener noreferrer">' + safe + '</a></div>';
        })
        .join('');
    }

    let aiHtml = '';
    if (f.ai_explanation && !f.ai_explanation.error) {
      const a = f.ai_explanation;
      const priority = safePriority(a.priority);
      const pr = priority
        ? '<span class="priority ' + priority + '">' + escapeHtml(priority.replace(/_/g, ' ')) + '</span>'
        : '';
      const aiActions = Array.isArray(a.bad_user_can) && a.bad_user_can.length
        ? a.bad_user_can
        : f.bad_user_can;
      aiHtml = '<details class="ai" open>' +
        '<summary>AI explanation ' + pr + '</summary>' +
        '<div class="ai-block">' +
          (a.plain_english ? '<span class="ai-label">What it is</span>' + escapeHtml(a.plain_english) : '') +
          badUserActionsHtml(aiActions) +
          (a.attacker_scenario ? '<span class="ai-label">How an attacker could misuse it</span>' + escapeHtml(a.attacker_scenario) : '') +
        '</div></details>';
    } else if (f.ai_explanation && f.ai_explanation.error) {
      aiHtml = '<div class="rem" style="color:#b45309">AI unavailable: ' + escapeHtml(f.ai_explanation.error) + '</div>' +
        '<div class="ai-block">' + badUserActionsHtml(f.bad_user_can) + '</div>';
    } else if (Array.isArray(f.bad_user_can) && f.bad_user_can.length) {
      aiHtml = '<div class="ai-block bad-user-finding">' + badUserActionsHtml(f.bad_user_can) + '</div>';
    }

    return '<div class="finding ' + sev + '">' +
      '<span class="sev ' + sev + '">' + escapeHtml(sev) + '</span>' + category + contextBadge + escapeHtml(detail) +
      matched + rem + refs + aiHtml +
    '</div>';
  }).join('');
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
