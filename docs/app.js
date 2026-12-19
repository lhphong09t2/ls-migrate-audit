(function () {
  'use strict';

  var CUTOFF_UTC_MS = Date.parse('2027-03-31T23:59:59Z');
  var CLI_MODES = {
    polar: {
      cmd: 'npx github:lhphong09t2/ls-migrate-audit . --target polar',
      note: 'Offline static scan ($0 API key). Outputs PII-redacted migration-audit.md + Polar Standard Webhooks skeleton.'
    },
    paddle: {
      cmd: 'npx github:lhphong09t2/ls-migrate-audit . --target paddle',
      note: 'Offline static scan ($0 API key). Maps LS events to Paddle Billing and flags custom license key needs.'
    },
    creem: {
      cmd: 'npx github:lhphong09t2/ls-migrate-audit . --target creem',
      note: 'Offline static scan ($0 API key). Outputs creem-signature HMAC adapter and Creem Licenses API mapping.'
    },
    store: {
      cmd: 'LEMONSQUEEZY_API_KEY=your_local_key npx github:lhphong09t2/ls-migrate-audit . --target all --audit-store',
      note: 'Optional local read-only audit against https://api.lemonsqueezy.com/v1/*. Segments Card vs PayPal churn % locally.'
    }
  };

  function updateCountdown() {
    var el = document.getElementById('cutoff-countdown');
    if (!el) return;
    var diffMs = CUTOFF_UTC_MS - Date.now();
    if (diffMs <= 0) {
      el.textContent = 'Cutoff reached (2027-03-31)';
      return;
    }
    var totalHours = Math.floor(diffMs / 3600000);
    var days = Math.floor(totalHours / 24);
    var hours = totalHours % 24;
    el.textContent = days + 'd ' + hours + 'h left until 2027-03-31';
  }

  function copyText(text, onDone) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(onDone, function () {
        fallbackCopy(text, onDone);
      });
      return;
    }
    fallbackCopy(text, onDone);
  }

  function fallbackCopy(text, onDone) {
    var area = document.createElement('textarea');
    area.value = text;
    area.setAttribute('readonly', '');
    area.className = 'sr-copy-temp';
    document.body.appendChild(area);
    area.select();
    try {
      document.execCommand('copy');
      onDone();
    } finally {
      document.body.removeChild(area);
    }
  }

  function setupCliTabs() {
    var cmdEl = document.getElementById('cli-cmd-text');
    var noteEl = document.getElementById('cli-cmd-note');
    var copyBtn = document.getElementById('copy-cli-btn');
    var tabBtns = document.querySelectorAll('[data-cli-mode]');
    if (!cmdEl || !noteEl || !copyBtn) return;

    tabBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var mode = btn.getAttribute('data-cli-mode');
        var spec = CLI_MODES[mode];
        if (!spec) return;
        tabBtns.forEach(function (other) {
          other.setAttribute('aria-selected', other === btn ? 'true' : 'false');
        });
        cmdEl.textContent = spec.cmd;
        noteEl.textContent = spec.note;
        copyBtn.textContent = 'Copy command';
      });
    });

    copyBtn.addEventListener('click', function () {
      var text = cmdEl.textContent || '';
      copyText(text, function () {
        copyBtn.textContent = 'Copied';
        window.setTimeout(function () {
          copyBtn.textContent = 'Copy command';
        }, 1800);
      });
    });
  }

  function looksLikeSecret(text) {
    return /(?:lmsq_|polar_oat_|polar_cl_|pdl_|creem_|sk_live_|whsec_|Bearer\s+[A-Za-z0-9._-]{8,}|LEMONSQUEEZY_API_KEY\s*=)/i.test(text);
  }

  function setupIntakeBrief() {
    var tierEl = document.getElementById('intake-tier');
    var targetEl = document.getElementById('intake-target');
    var stackEl = document.getElementById('intake-stack');
    var repoEl = document.getElementById('intake-repo');
    var notesEl = document.getElementById('intake-notes');
    var outputEl = document.getElementById('brief-preview');
    var warnEl = document.getElementById('secret-warning');
    var copyBriefBtn = document.getElementById('copy-brief-btn');
    var mailtoLink = document.getElementById('mailto-brief-link');
    var selectTierBtns = document.querySelectorAll('[data-select-tier]');

    if (!tierEl || !targetEl || !stackEl || !repoEl || !notesEl || !outputEl || !mailtoLink) {
      return;
    }

    function refreshBrief() {
      var rawNotes = (notesEl.value || '').trim();
      var hasSecret = looksLikeSecret(rawNotes) || looksLikeSecret(repoEl.value || '');
      if (warnEl) {
        warnEl.textContent = hasSecret
          ? 'Secret pattern detected and stripped. Never paste live API keys or webhook secrets.'
          : 'Zero Key Custody: attach only your redacted migration-audit.md when emailing.';
      }
      var safeNotes = hasSecret ? '[REDACTED — remove raw keys before sending]' : (rawNotes || 'Attach redacted migration-audit.md output');
      var briefLines = [
        'FlowBench Lab Async Migration Intake',
        'Tier: ' + tierEl.value,
        'Target MoR: ' + targetEl.value,
        'Stack / Framework: ' + ((stackEl.value || '').trim() || 'Node / Next.js / TypeScript'),
        'Repo URL (or private GitHub handle for scoped PR invite): ' + ((repoEl.value || '').trim() || 'TBD'),
        'Audit Summary / Notes: ' + safeNotes,
        'Delivery Constraint: 100% Async PR + automated unit tests (zero meetings, zero API key custody).'
      ];
      var briefText = briefLines.join('\n');
      outputEl.textContent = briefText;

      var subject = 'Async LS Migration Brief (' + tierEl.value + ' -> ' + targetEl.value + ')';
      var href = 'mailto:lhphong09t2@gmail.com?subject=' + encodeURIComponent(subject) + '&body=' + encodeURIComponent(briefText);
      mailtoLink.setAttribute('href', href);
    }

    [tierEl, targetEl, stackEl, repoEl, notesEl].forEach(function (field) {
      field.addEventListener('input', refreshBrief);
      field.addEventListener('change', refreshBrief);
    });

    selectTierBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var tierVal = btn.getAttribute('data-select-tier');
        if (tierVal) {
          tierEl.value = tierVal;
          refreshBrief();
        }
      });
    });

    if (copyBriefBtn) {
      copyBriefBtn.addEventListener('click', function () {
        copyText(outputEl.textContent || '', function () {
          copyBriefBtn.textContent = 'Brief copied';
          window.setTimeout(function () {
            copyBriefBtn.textContent = 'Copy async brief';
          }, 1800);
        });
      });
    }

    refreshBrief();
  }

  updateCountdown();
  setupCliTabs();
  setupIntakeBrief();
})();
