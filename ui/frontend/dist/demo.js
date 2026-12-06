'use strict';

// Demo backend: used only when the page is opened in an ordinary browser
// instead of inside the proctrace app, so the interface can be previewed
// without an agent. It mimics the Go methods with made-up sample data.

(function () {
  if (window.go && window.go.main && window.go.main.App) return; // real backend present

  const t0 = Date.now();
  const iso = minutesAgo => new Date(t0 - minutesAgo * 60000).toISOString();
  const H = c => c.repeat(64).slice(0, 64);

  let pidCounter = 0;
  const procs = [];
  function add(pid, ppid, name, path, extra = {}) {
    procs.push(Object.assign({
      pid, ppid, claimedPpid: ppid, parentName: '', parentStatus: ppid ? 'verified' : 'no_parent',
      name, path, commandLine: path ? `"${path}"` : '', commandLineSource: path ? 'kernel' : '', originalName: name, sha256: path ? H((++pidCounter % 9).toString(16)) : '',
      start: iso(600 - pid / 100), firstSeen: iso(5), score: 0, detections: [], creatorPid: ppid, creatorName: '', spoofed: false,
    }, extra));
  }
  const sys = 'C:\\Windows\\System32\\';

  add(4, 0, 'System', '', { commandLine: '' });
  add(108, 4, 'Registry', '', { commandLine: '' });
  add(468, 4, 'smss.exe', sys + 'smss.exe');
  add(640, 0, 'csrss.exe', sys + 'csrss.exe', { parentStatus: 'parent_exited', claimedPpid: 560 });
  add(736, 0, 'wininit.exe', sys + 'wininit.exe', { parentStatus: 'parent_exited', claimedPpid: 560 });
  add(884, 736, 'services.exe', sys + 'services.exe');
  add(904, 736, 'lsass.exe', sys + 'lsass.exe');
  add(1172, 884, 'svchost.exe', sys + 'svchost.exe', { commandLine: sys + 'svchost.exe -k DcomLaunch -p' });
  add(1372, 884, 'svchost.exe', sys + 'svchost.exe', { commandLine: sys + 'svchost.exe -k netsvcs -p' });
  add(2120, 884, 'MsMpEng.exe', 'C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.25010.11-0\\MsMpEng.exe');
  add(2604, 884, 'proctrace.exe', 'C:\\Program Files\\proctrace\\proctrace.exe',
    { commandLine: '"C:\\Program Files\\proctrace\\proctrace.exe" service -config "C:\\Program Files\\proctrace\\config.json"' });
  add(6016, 1372, 'RuntimeBroker.exe', sys + 'RuntimeBroker.exe', { commandLine: sys + 'RuntimeBroker.exe -Embedding' });
  add(3220, 0, 'explorer.exe', 'C:\\Windows\\explorer.exe', { parentStatus: 'parent_exited', claimedPpid: 3180 });
  add(5120, 3220, 'chrome.exe', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe');
  add(5188, 5120, 'chrome.exe', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', { commandLine: 'chrome.exe --type=renderer --lang=en-GB' });
  add(5212, 5120, 'chrome.exe', 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe', { commandLine: 'chrome.exe --type=gpu-process' });
  add(6852, 3220, 'Code.exe', 'C:\\Users\\alex\\AppData\\Local\\Programs\\Microsoft VS Code\\Code.exe', { originalName: 'electron.exe' });
  add(7340, 3220, 'WINWORD.EXE', 'C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE',
    { commandLine: '"WINWORD.EXE" /n "C:\\Users\\alex\\Downloads\\Invoice_2026.docm"' });
  add(7412, 7340, 'update.exe', 'C:\\Users\\alex\\AppData\\Local\\Temp\\update.exe', {
    originalName: 'PowerShell.EXE.MUI', score: 85, sha256: H('d8f1'),
    commandLine: 'update.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...',
    detections: [
      { rule_id: 'PT-W001', title: 'Office application spawned a shell or script host', severity: 'high', score: 75, attack: ['T1204.002', 'T1059'], reason: 'process update.exe (originally powershell.exe); parent WINWORD.EXE' },
      { rule_id: 'PT-W014', title: 'Renamed Windows system utility', severity: 'high', score: 75, attack: ['T1036.003'], reason: 'renamed copy of powershell.exe running as update.exe' },
      { rule_id: 'PT-W013', title: 'Executable running from a user-writable location', severity: 'low', score: 30, attack: ['T1204.002'], reason: 'path contains \\appdata\\local\\temp\\' },
    ],
  });
  add(7488, 3220, 'cmd.exe', sys + 'cmd.exe', {
    score: 80, creatorPid: 7412, creatorName: 'update.exe', creatorPath: 'C:\\Users\\alex\\AppData\\Local\\Temp\\update.exe', spoofed: true,
    commandLine: 'cmd.exe /c whoami /all > %TEMP%\\w.txt',
    detections: [
      { rule_id: 'PT-W016', title: 'Parent process spoofed', severity: 'high', score: 80, attack: ['T1134.004'], reason: 'created by update.exe (PID 7412) but claims parent explorer.exe (PID 3220)' },
    ],
  });
  add(8020, 3220, 'scvhost.exe', 'C:\\Users\\Public\\scvhost.exe', {
    score: 75, originalName: 'ping.exe',
    detections: [
      { rule_id: 'PT-W005', title: 'Process name imitates a Windows system process', severity: 'high', score: 70, attack: ['T1036.005'], reason: 'name "scvhost.exe" resembles svchost.exe (1 edit away)' },
      { rule_id: 'PT-W013', title: 'Executable running from a user-writable location', severity: 'low', score: 30, attack: ['T1204.002'], reason: 'path contains \\users\\public\\' },
    ],
  });
  add(8500, 3220, 'CodeSetup-stable.exe', 'C:\\Users\\alex\\AppData\\Local\\Temp\\vscode-stable-user-x64\\CodeSetup-stable.exe', {
    score: 30,
    detections: [{ rule_id: 'PT-W013', title: 'Executable running from a user-writable location', severity: 'low', score: 30, attack: ['T1204.002'], reason: 'path contains \\appdata\\local\\temp\\' }],
  });
  add(9100, 3220, 'WindowsTerminal.exe', 'C:\\Program Files\\WindowsApps\\Microsoft.WindowsTerminal_1.25.3131.0_x64__8wekyb3d8bbwe\\WindowsTerminal.exe');
  add(9180, 9100, 'powershell.exe', sys + 'WindowsPowerShell\\v1.0\\powershell.exe', { originalName: 'PowerShell.EXE.MUI' });
  add(9300, 3220, 'SearchHost.exe', 'C:\\Windows\\SystemApps\\MicrosoftWindows.Client.CBS_cw5n1h2txyewy\\SearchHost.exe',
    { creatorPid: 1172, creatorName: 'svchost.exe', creatorPath: sys + 'svchost.exe', spoofed: true });

  const byPid = new Map(procs.map(p => [p.pid, p]));
  for (const p of procs) {
    const parent = byPid.get(p.claimedPpid);
    if (parent) p.parentName = parent.name;
    if (p.spoofed) p.parentName = 'explorer.exe';
  }

  const alerts = procs.filter(p => p.score > 0).map((p, i) => ({
    time: iso(4 - i * 0.7), type: 'start', score: p.score, pid: p.pid, name: p.name, path: p.path,
    commandLine: p.commandLine, parentName: p.parentName, parentPid: p.claimedPpid, sha256: p.sha256,
    detections: p.detections, exitCode: null, end: '',
    creatorPid: p.creatorPid, creatorName: p.creatorName, creatorPath: p.creatorPath || '', spoofed: p.spoofed,
    commandLineSource: p.commandLineSource,
  })).reverse();
  alerts.unshift({ time: iso(0.5), type: 'end', score: 75, pid: 8020, name: 'scvhost.exe', path: 'C:\\Users\\Public\\scvhost.exe',
    commandLine: 'scvhost.exe -n 120 127.0.0.1', parentName: 'explorer.exe', parentPid: 3220, sha256: H('e4'),
    detections: procs.find(p => p.pid === 8020).detections, exitCode: 0, end: iso(0.5) });

  let settings = { dataDir: 'C:\\Program Files\\proctrace\\data', minScore: 50, pollSeconds: 2 };

  window.PTDemo = {
    Snapshot: () => Promise.resolve({
      status: { state: 'online', message: '', dataDir: settings.dataDir, ageSeconds: Math.random() * 1.5, collector: 'etw', host: 'DEMO-PC', agentVersion: 'v0.5.0' },
      summary: { processes: procs.length, alerting: procs.filter(p => p.score > 0).length, max_score: 85 },
      processes: procs,
    }),
    Alerts: () => Promise.resolve({ state: '', message: '', alerts }),
    GetSettings: () => Promise.resolve(settings),
    SaveSettings: s => {
      if (!s.dataDir) return Promise.reject(new Error('choose the agent\'s data folder'));
      if (!(s.minScore >= 0 && s.minScore <= 100)) return Promise.reject(new Error('the alert threshold must be between 0 and 100'));
      settings = s;
      return Promise.resolve(s);
    },
    ChooseDataDir: () => Promise.resolve(''),
    OpenVirusTotal: () => Promise.reject(new Error('demo mode: links open only in the app')),
    OpenAttack: () => Promise.reject(new Error('demo mode: links open only in the app')),
    Version: () => Promise.resolve('demo'),
  };
})();