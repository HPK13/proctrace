// Tests for the GUI's pure logic. Run with:  node --test ui/frontend/tests/app.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert');
const PT = require('../dist/app.js');

const procs = [
  { pid: 4, ppid: 0, name: 'System', start: '2026-12-01T00:00:00Z', score: 0, detections: [] },
  { pid: 100, ppid: 4, name: 'explorer.exe', start: '2026-12-01T00:01:00Z', score: 0, detections: [] },
  { pid: 300, ppid: 100, name: 'WINWORD.EXE', start: '2026-12-01T00:03:00Z', score: 0, detections: [] },
  { pid: 200, ppid: 100, name: 'chrome.exe', start: '2026-12-01T00:02:00Z', score: 0, path: 'C:\\Chrome\\chrome.exe', detections: [] },
  { pid: 400, ppid: 300, name: 'update.exe', start: '2026-12-01T00:04:00Z', score: 85, commandLine: 'update.exe -enc AAAA',
    detections: [{ rule_id: 'PT-W014', title: 'Renamed Windows system utility' }] },
  { pid: 500, ppid: 999, name: 'orphan.exe', start: '2026-12-01T00:05:00Z', score: 30, detections: [] },
];

test('severity bands', () => {
  assert.deepStrictEqual([0, 10, 45, 60, 90].map(PT.severity), ['none', 'low', 'med', 'high', 'crit']);
});

test('buildTree links children and orders them by start time', () => {
  const t = PT.buildTree(procs);
  assert.deepStrictEqual(t.roots.map(p => p.pid), [4, 500]); // 500's parent is not in the list
  assert.deepStrictEqual(t.children.get(100).map(p => p.pid), [200, 300]);
  assert.deepStrictEqual(t.children.get(300).map(p => p.pid), [400]);
});

test('a process listing itself as parent does not loop', () => {
  const t = PT.buildTree([{ pid: 7, ppid: 7, name: 'x', score: 0 }]);
  assert.deepStrictEqual(t.roots.map(p => p.pid), [7]);
});

test('search keeps the ancestors of matches', () => {
  const t = PT.buildTree(procs);
  const show = PT.visibleSet(t, 'update', null);
  assert.deepStrictEqual([...show].sort((a, b) => a - b), [4, 100, 300, 400]);
});

test('search matches PID, path, command line and rule', () => {
  for (const q of ['200', 'c:\\chrome', '-enc', 'pt-w014', 'renamed windows']) {
    assert.ok(PT.visibleSet(PT.buildTree(procs), q, null).size > 0, q);
  }
  assert.strictEqual(PT.visibleSet(PT.buildTree(procs), 'nothing-matches', null).size, 0);
});

test('score filter shows flagged processes with their ancestors', () => {
  const show = PT.visibleSet(PT.buildTree(procs), '', 50);
  assert.deepStrictEqual([...show].sort((a, b) => a - b), [4, 100, 300, 400]);
});

test('no filter means show everything', () => {
  assert.strictEqual(PT.visibleSet(PT.buildTree(procs), '', null), null);
});

test('ages read naturally', () => {
  assert.deepStrictEqual([0.4, 12, 600, 7200].map(PT.fmtAge), ['just now', '12 s ago', '10 min ago', '2 h ago']);
});

test('zero times show as empty', () => {
  assert.strictEqual(PT.fmtTime('0001-01-01T00:00:00Z'), '');
  assert.strictEqual(PT.fmtTime(''), '');
});

test('spoofKind separates PT-W016 alerts from Windows reparenting', () => {
  assert.strictEqual(PT.spoofKind({ spoofed: false, detections: [] }), '');
  assert.strictEqual(PT.spoofKind({ spoofed: true, detections: [] }), 'expected');
  assert.strictEqual(PT.spoofKind({ spoofed: true }), 'expected');
  assert.strictEqual(PT.spoofKind({ spoofed: true, detections: [{ rule_id: 'PT-W016' }] }), 'alert');
  assert.strictEqual(PT.spoofKind(null), '');
});

test('cmdSourceText explains each source', () => {
  assert.match(PT.cmdSourceText('kernel'), /kernel/);
  assert.match(PT.cmdSourceText('process'), /running process/);
  assert.strictEqual(PT.cmdSourceText(''), '');
  assert.strictEqual(PT.cmdSourceText(undefined), '');
});

test('isKernelProcess only matches path-less kernel processes', () => {
  assert.ok(PT.isKernelProcess({ name: 'Registry', path: '' }));
  assert.ok(PT.isKernelProcess({ name: 'System', path: '' }));
  assert.ok(!PT.isKernelProcess({ name: 'System', path: 'C:\\Users\\Public\\System' }));
  assert.ok(!PT.isKernelProcess({ name: 'reg.exe', path: '' }));
  assert.ok(!PT.isKernelProcess(null));
});