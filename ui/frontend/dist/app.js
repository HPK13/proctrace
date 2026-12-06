'use strict';

// proctrace GUI.
//
// Security: every string shown here comes from process data that attackers
// can control (names, paths, command lines). It is always inserted with
// textContent / DOM nodes, never as HTML, so it cannot run script inside
// the app. Links are opened by the Go side from validated values only.

// ---- Pure helpers (also loaded by tests/app.test.js under Node) ----------

const PT = (() => {
  function severity(score) {
    if (score >= 80) return 'crit';
    if (score >= 55) return 'high';
    if (score >= 40) return 'med';
    if (score > 0) return 'low';
    return 'none';
  }

  // buildTree indexes processes by PID and groups children under their
  // parent (ppid is only set by the backend when the parent was verified).
  function buildTree(procs) {
    const byPid = new Map();
    const children = new Map();
    for (const p of procs) byPid.set(p.pid, p);
    const roots = [];
    for (const p of procs) {
      if (p.ppid && byPid.has(p.ppid) && p.ppid !== p.pid) {
        if (!children.has(p.ppid)) children.set(p.ppid, []);
        children.get(p.ppid).push(p);
      } else {
        roots.push(p);
      }
    }
    const order = (a, b) => (a.start || '').localeCompare(b.start || '') || a.pid - b.pid;
    roots.sort(order);
    for (const list of children.values()) list.sort(order);
    return { byPid, children, roots };
  }

  function matches(p, q) {
    if (!q) return true;
    q = q.toLowerCase();
    return String(p.pid) === q ||
      (p.name || '').toLowerCase().includes(q) ||
      (p.path || '').toLowerCase().includes(q) ||
      (p.commandLine || '').toLowerCase().includes(q) ||
      (p.detections || []).some(d => (d.title || '').toLowerCase().includes(q) || (d.rule_id || '').toLowerCase() === q);
  }

  // visibleSet returns the PIDs to show: processes matching the filters,
  // plus all their ancestors so the tree keeps its shape. null = show all.
  function visibleSet(tree, query, minScore) {
    if (!query && minScore == null) return null;
    const show = new Set();
    for (const p of tree.byPid.values()) {
      if (!matches(p, query)) continue;
      if (minScore != null && p.score < minScore) continue;
      let cur = p;
      const seen = new Set();
      while (cur && !show.has(cur.pid) && !seen.has(cur.pid)) {
        seen.add(cur.pid);
        show.add(cur.pid);
        cur = cur.ppid ? tree.byPid.get(cur.ppid) : null;
      }
    }
    return show;
  }

  function fmtAge(seconds) {
    if (seconds < 1.5) return 'just now';
    if (seconds < 90) return `${Math.round(seconds)} s ago`;
    if (seconds < 5400) return `${Math.round(seconds / 60)} min ago`;
    return `${Math.round(seconds / 3600)} h ago`;
  }

  function fmtTime(iso, now = new Date()) {
    if (!iso || iso.startsWith('0001-')) return '';
    const d = new Date(iso);
    if (isNaN(d)) return '';
    const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    return d.toDateString() === now.toDateString() ? time : `${d.toLocaleDateString()} ${time}`;
  }

  // spoofKind says how to show a process whose real creator differs from its
  // claimed parent: 'alert' when the agent raised PT-W016, 'expected' when the
  // rule's exception applied (Windows itself does this for UAC, packaged apps
  // and error reporting, from svchost.exe), '' when the parent is genuine.
  function spoofKind(p) {
    if (!p || !p.spoofed) return '';
    return (p.detections || []).some(d => d.rule_id === 'PT-W016') ? 'alert' : 'expected';
  }

  // cmdSourceText explains where a command line came from.
  function cmdSourceText(src) {
    if (src === 'kernel') return 'Recorded by the kernel when the process was created.';
    if (src === 'process') return 'Read from the running process; it could have been changed after the process started.';
    return '';
  }

  // isKernelProcess: pseudo-processes the kernel creates itself, which have
  // no program file and never a command line.
  const KERNEL_PROCS = new Set(['system', 'registry', 'memory compression', 'secure system', 'idle', 'system idle process']);
  function isKernelProcess(p) {
    return !!p && !p.path && KERNEL_PROCS.has(String(p.name || '').toLowerCase());
  }

  return { severity, buildTree, matches, visibleSet, fmtAge, fmtTime, spoofKind, cmdSourceText, isKernelProcess };
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = PT;
} else {
  startApp();
}

// ---- The app ---------------------------------------------------------------

function startApp() {
  // window.go.main.App is the Go backend, injected by Wails. Opened in a
  // plain browser, the app runs on demo data instead (demo.js).
  const live = !!(window.go && window.go.main && window.go.main.App);
  const api = live ? window.go.main.App : window.PTDemo;

  const ui = {
    snapshot: null,
    alerts: [],
    settings: { minScore: 50, pollSeconds: 2, dataDir: '' },
    tab: 'processes',
    selected: null, // { kind: 'proc' | 'alert', key, data }
    collapsed: new Set(),
    query: '',
    flaggedOnly: false,
    timer: null,
  };

  const $ = id => document.getElementById(id);

  // el builds a DOM element. Children may be nodes or strings; strings
  // become text nodes, never HTML.
  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v == null || v === false) continue;
      if (k === 'class') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else node.setAttribute(k, v === true ? '' : String(v));
    }
    for (const c of children.flat()) {
      if (c == null || c === false) continue;
      node.appendChild(typeof c === 'string' || typeof c === 'number' ? document.createTextNode(String(c)) : c);
    }
    return node;
  }

  function spoofTag(p) {
    const kind = PT.spoofKind(p);
    if (kind === 'alert') {
      return el('span', { class: 'tag', title: 'The real creator differs from the claimed parent (PT-W016)' }, 'spoofed parent');
    }
    if (kind === 'expected') {
      return el('span', { class: 'tag quiet', title: `Created by ${p.creatorName || 'PID ' + p.creatorPid} on behalf of its parent; normal for Windows` }, 'reparented');
    }
    return null;
  }

  function scoreBadge(score) {
    const sev = PT.severity(score);
    const cls = `score sev-${sev}` + (score > 0 && score < ui.settings.minScore ? ' info-only' : '');
    return el('span', { class: cls, title: score > 0 && score < ui.settings.minScore ? 'Below your alert threshold: informational' : null },
      score > 0 ? String(score) : '–');
  }

  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.classList.remove('hidden');
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => t.classList.add('hidden'), 3000);
  }

  function call(promise, what) {
    return Promise.resolve(promise).catch(err => toast(`${what}: ${err && err.message ? err.message : err}`));
  }

  // ---- Status and banner ----

  function renderStatus(snap) {
    const st = snap.status;
    const s = $('status');
    s.className = 'status status-' + (live ? st.state : 'demo');
    if (!live) {
      s.textContent = 'Demo data';
    } else if (st.state === 'online' || st.state === 'stale') {
      const parts = [st.state === 'online' ? 'Online' : 'Agent stopped', (st.collector || '').toUpperCase(), st.host, 'updated ' + PT.fmtAge(st.ageSeconds)];
      s.textContent = parts.filter(Boolean).join(' · ');
    } else {
      s.textContent = { missing: 'No data', denied: 'Access denied', error: 'Error' }[st.state] || st.state;
    }

    const b = $('banner');
    let msg = '';
    let cls = 'banner';
    if (!live) {
      msg = 'Showing built-in demo data: this page is not running inside the proctrace app.';
      cls += ' demo';
    } else if (st.state !== 'online') {
      msg = st.message;
      if (st.state === 'denied' || st.state === 'error') cls += ' bad';
    } else if (st.schemaWarning) {
      msg = st.schemaWarning;
    }
    b.className = msg ? cls : 'banner hidden';
    b.textContent = msg;

    $('c-procs').textContent = snap.summary ? snap.summary.processes : '–';
    $('c-flagged').textContent = snap.processes.filter(p => p.score >= ui.settings.minScore).length;
    $('c-max').textContent = snap.summary ? snap.summary.max_score : '–';
  }

  // ---- Process tree ----

  function renderTree() {
    const snap = ui.snapshot;
    const box = $('tree');
    if (!snap) return;
    const tree = PT.buildTree(snap.processes);
    const show = PT.visibleSet(tree, ui.query, ui.flaggedOnly ? ui.settings.minScore : null);
    const filtering = show !== null;
    const rows = [];

    const walk = (p, depth) => {
      if (show && !show.has(p.pid)) return;
      const kids = (tree.children.get(p.pid) || []).filter(c => !show || show.has(c.pid));
      const open = filtering || !ui.collapsed.has(p.pid);
      const selected = ui.selected && ui.selected.kind === 'proc' && ui.selected.key === p.pid;
      const flagged = p.score >= ui.settings.minScore;
      const dimmed = filtering && !PT.matches(p, ui.query) || (ui.flaggedOnly && !flagged);

      const caret = el('button', {
        class: 'caret' + (kids.length ? '' : ' leaf'), type: 'button', tabindex: '-1',
        'aria-label': open ? 'Collapse' : 'Expand',
        onclick: e => {
          e.stopPropagation();
          ui.collapsed.has(p.pid) ? ui.collapsed.delete(p.pid) : ui.collapsed.add(p.pid);
          renderTree();
        },
      }, kids.length ? (open ? '▾' : '▸') : '');

      const name = el('span', { class: 'namecell' }, caret,
        el('span', { class: 'name', title: p.name }, p.name || '(unknown)'),
        spoofTag(p));
      name.style.paddingLeft = (depth * 16) + 'px';

      rows.push(el('div', {
        class: 'row' + (selected ? ' selected' : '') + (flagged ? ' flagged' : '') + (dimmed ? ' dim' : ''),
        role: 'treeitem', 'aria-expanded': kids.length ? String(open) : null,
        onclick: () => select({ kind: 'proc', key: p.pid, data: p }),
      },
      name,
      el('span', { class: 'pid' }, String(p.pid)),
      el('span', {}, scoreBadge(p.score)),
      el('span', { class: 'cell path', title: p.path || '' }, p.path || '')));

      if (open) for (const c of kids) walk(c, depth + 1);
    };
    for (const r of tree.roots) walk(r, 0);

    box.replaceChildren(...rows);
    const empty = $('tree-empty');
    if (rows.length === 0) {
      empty.textContent = snap.processes.length === 0 ? 'No processes to show yet.' : 'No processes match the filter.';
      empty.classList.remove('hidden');
    } else {
      empty.classList.add('hidden');
    }
  }

  // ---- Alerts ----

  const typeLabel = { start: 'started', info: 'running at agent start', end: 'exited' };

  function renderAlerts() {
    const box = $('alert-list');
    const q = ui.query;
    const list = ui.alerts.filter(a => PT.matches(a, q) && (!ui.flaggedOnly || a.score >= ui.settings.minScore));
    const rows = list.map((a, i) => {
      const key = `${a.time}|${a.pid}|${a.type}`;
      const selected = ui.selected && ui.selected.kind === 'alert' && ui.selected.key === key;
      const what = (a.detections || []).map(d => d.title).join('; ');
      return el('div', {
        class: 'alert-row' + (selected ? ' selected' : '') + (a.score < ui.settings.minScore ? ' dim' : ''),
        onclick: () => select({ kind: 'alert', key, data: a }),
      },
      el('span', { class: 'muted' }, PT.fmtTime(a.time)),
      el('span', {}, scoreBadge(a.score)),
      el('span', { class: 'cell name', title: a.name }, a.name || '(unknown)', el('span', { class: 'muted' }, ' ' + (typeLabel[a.type] || a.type || ''))),
      el('span', { class: 'pid' }, String(a.pid)),
      el('span', { class: 'cell', title: what }, what));
    });
    box.replaceChildren(...rows);

    const flagged = ui.alerts.filter(a => a.score >= ui.settings.minScore).length;
    $('alert-count').textContent = flagged ? String(flagged) : '';
    const empty = $('alerts-empty');
    if (rows.length === 0) {
      empty.textContent = ui.alertsMessage || (ui.alerts.length ? 'No alerts match the filter.' : 'No alerts yet.');
      empty.classList.remove('hidden');
    } else {
      empty.classList.add('hidden');
    }
  }

  // ---- Details ----

  function select(sel) {
    ui.selected = sel;
    renderDetails();
    ui.tab === 'processes' ? renderTree() : renderAlerts();
  }

  function field(dl, label, value) {
    if (value == null || value === '') return;
    dl.append(el('dt', {}, label), el('dd', {}, value));
  }

  function detectionCard(d) {
    const sev = PT.severity(d.score);
    return el('div', { class: 'det sev-border-' + sev },
      el('div', { class: 'det-title' }, el('span', { class: `score sev-${sev}` }, String(d.score)), d.title || d.rule_id),
      d.reason ? el('div', { class: 'det-reason' }, d.reason) : null,
      el('div', { class: 'det-meta' },
        el('span', { class: 'mono' }, d.rule_id || ''),
        d.severity ? el('span', {}, d.severity) : null,
        ...(d.attack || []).map(id => el('button', {
          class: 'linkbtn mono', type: 'button', title: 'Open on attack.mitre.org',
          onclick: () => call(api.OpenAttack(id), 'Could not open MITRE ATT&CK'),
        }, id))));
  }

  function renderDetails() {
    const box = $('details');
    const sel = ui.selected;
    if (!sel) {
      box.replaceChildren(el('p', { class: 'muted' }, 'Select a process or an alert to see its details.'));
      return;
    }
    const p = sel.data;
    const isAlert = sel.kind === 'alert';
    const out = [];

    out.push(el('h2', {}, p.name || '(unknown)'));
    out.push(el('div', { class: 'subtitle' }, `PID ${p.pid}`, ' · ', scoreBadge(p.score),
      isAlert ? ` · ${typeLabel[p.type] || p.type || ''} ${PT.fmtTime(p.time)}` : ''));

    if (sel.exited) out.push(el('div', { class: 'note' }, 'This process has exited. Showing its last known details.'));
    const spoof = PT.spoofKind(p);
    const claimed = `PID ${isAlert ? p.parentPid : p.claimedPpid}${p.parentName ? ' (' + p.parentName + ')' : ''}`;
    const creator = `PID ${p.creatorPid}${p.creatorName ? ' (' + p.creatorName + ')' : ''}`;
    if (spoof === 'alert') {
      out.push(el('div', { class: 'note bad' },
        `Spoofed parent: it claims parent ${claimed}, but was really created by ${creator}.`));
    } else if (spoof === 'expected') {
      out.push(el('div', { class: 'note' },
        `Reparented: created by ${creator} on behalf of ${claimed}. Windows does this itself for UAC elevation, packaged apps and error reporting, so rule PT-W016 does not fire for a creator in System32.`));
    }

    const dets = p.detections || [];
    if (dets.length) {
      out.push(el('h3', {}, dets.length === 1 ? 'Detection' : `Detections (${dets.length})`));
      for (const d of dets) out.push(detectionCard(d));
    }

    out.push(el('h3', {}, 'Process'));
    const dl = el('dl', { class: 'fields' });
    const parentPid = isAlert ? p.parentPid : p.claimedPpid;
    field(dl, 'Parent', parentPid ? `${p.parentName || '(unknown)'} · PID ${parentPid}` : '');
    if (p.spoofed) {
      field(dl, 'Created by', el('span', {}, `${p.creatorName || '(unknown)'} · PID ${p.creatorPid}`,
        p.creatorPath ? el('div', { class: 'mono' }, p.creatorPath) : null));
    }
    if (!isAlert && p.parentStatus && p.parentStatus !== 'verified' && p.parentStatus !== 'no_parent') {
      field(dl, 'Parent status', { parent_exited: 'parent has exited', pid_reused: 'parent PID was reused: not linked' }[p.parentStatus] || p.parentStatus);
    }
    field(dl, 'Path', p.path ? el('span', { class: 'mono' }, p.path) : '');
    field(dl, 'Original name', p.originalName);
    field(dl, 'Started', PT.fmtTime(p.start));
    if (isAlert && p.type === 'end') {
      field(dl, 'Exited', PT.fmtTime(p.end));
      if (p.exitCode != null) field(dl, 'Exit code', String(p.exitCode));
    }
    if (p.sha256) {
      field(dl, 'SHA-256', el('span', {},
        el('span', { class: 'mono' }, p.sha256), ' ',
        el('button', { class: 'btn small', type: 'button', onclick: () => call(api.OpenVirusTotal(p.sha256), 'Could not open VirusTotal') }, 'VirusTotal')));
    }
    out.push(dl);

    out.push(el('h3', {}, 'Command line'));
    if (p.commandLine) {
      out.push(el('pre', { class: 'cmd' }, p.commandLine));
      const src = PT.cmdSourceText(p.commandLineSource);
      if (src) out.push(el('p', { class: 'muted small' }, src));
    } else if (PT.isKernelProcess(p)) {
      out.push(el('p', { class: 'muted' }, 'None: this is a kernel process with no program file or command line.'));
    } else {
      out.push(el('p', { class: 'note' },
        'Not captured. Rules that look at command lines could not check this process. ' +
        'This happens when the process exited before its command line could be read and kernel command lines are unavailable, or when the process is protected.'));
    }

    box.replaceChildren(...out);
  }

  // ---- Data refresh ----

  function refreshSnapshot() {
    return Promise.resolve(api.Snapshot()).then(snap => {
      ui.snapshot = snap;
      renderStatus(snap);
      // Keep the selected process's details current, or mark it exited.
      if (ui.selected && ui.selected.kind === 'proc') {
        const now = snap.processes.find(p => p.pid === ui.selected.key);
        if (now) { ui.selected.data = now; ui.selected.exited = false; } else { ui.selected.exited = true; }
        renderDetails();
      }
      if (ui.tab === 'processes') renderTree();
    }).catch(err => {
      const s = $('status');
      s.className = 'status status-error';
      s.textContent = 'Error: ' + (err && err.message ? err.message : err);
    });
  }

  function refreshAlerts() {
    return Promise.resolve(api.Alerts(300)).then(list => {
      ui.alerts = list.alerts || [];
      ui.alertsMessage = list.state ? list.message : '';
      renderAlerts();
    }).catch(() => {});
  }

  function schedule() {
    clearInterval(ui.timer);
    let tick = 0;
    ui.timer = setInterval(() => {
      refreshSnapshot();
      if (++tick % 3 === 0 || ui.tab === 'alerts') refreshAlerts();
    }, Math.max(1, ui.settings.pollSeconds) * 1000);
  }

  // ---- Settings ----

  function openSettings() {
    $('set-datadir').value = ui.settings.dataDir || '';
    $('set-minscore').value = ui.settings.minScore;
    $('set-poll').value = ui.settings.pollSeconds;
    $('set-error').classList.add('hidden');
    $('settings').showModal();
  }

  function saveSettings() {
    const s = {
      dataDir: $('set-datadir').value.trim(),
      minScore: parseInt($('set-minscore').value, 10),
      pollSeconds: parseInt($('set-poll').value, 10),
    };
    Promise.resolve(api.SaveSettings(s)).then(saved => {
      ui.settings = saved;
      $('settings').close();
      applySettings();
      refreshSnapshot();
      refreshAlerts();
    }).catch(err => {
      const e = $('set-error');
      e.textContent = err && err.message ? err.message : String(err);
      e.classList.remove('hidden');
    });
  }

  function applySettings() {
    $('flagged-label').textContent = `Score ≥ ${ui.settings.minScore} only`;
    schedule();
  }

  // ---- Wiring ----

  for (const t of document.querySelectorAll('.tab')) {
    t.addEventListener('click', () => {
      ui.tab = t.dataset.tab;
      for (const o of document.querySelectorAll('.tab')) {
        o.classList.toggle('active', o === t);
        o.setAttribute('aria-selected', String(o === t));
      }
      $('processes').classList.toggle('hidden', ui.tab !== 'processes');
      $('alerts').classList.toggle('hidden', ui.tab !== 'alerts');
      ui.tab === 'processes' ? renderTree() : (renderAlerts(), refreshAlerts());
    });
  }
  let searchTimer = null;
  $('search').addEventListener('input', e => {
    clearTimeout(searchTimer);
    searchTimer = setTimeout(() => {
      ui.query = e.target.value.trim();
      ui.tab === 'processes' ? renderTree() : renderAlerts();
    }, 120);
  });
  $('flagged-only').addEventListener('change', e => {
    ui.flaggedOnly = e.target.checked;
    ui.tab === 'processes' ? renderTree() : renderAlerts();
  });
  $('settings-btn').addEventListener('click', openSettings);
  $('set-cancel').addEventListener('click', () => $('settings').close());
  $('set-save').addEventListener('click', saveSettings);
  $('set-browse').addEventListener('click', () => {
    call(Promise.resolve(api.ChooseDataDir()).then(dir => { if (dir) $('set-datadir').value = dir; }), 'Could not open the folder picker');
  });

  Promise.resolve(api.GetSettings()).then(s => { ui.settings = s; }).catch(() => {}).finally(() => {
    applySettings();
    refreshSnapshot();
    refreshAlerts();
  });
}