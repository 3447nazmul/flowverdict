#!/usr/bin/env node
// n8n workflow doctor — validation prototype v1. Zero dependencies.
// Usage: node doctor.mjs <workflow.json> [--json]
// Exit: 0 pass/warn, 1 fail, 2 usage/unreadable.
import { readFileSync } from 'node:fs';

const args = process.argv.slice(2).filter(a => !a.startsWith('--'));
const flags = new Set(process.argv.slice(2).filter(a => a.startsWith('--')));
const file = args[0];
if (!file) { console.error('usage: node doctor.mjs <workflow.json>'); process.exit(2); }
let raw;
try { raw = readFileSync(file, 'utf8'); } catch { console.error('cannot read ' + file); process.exit(2); }

const findings = [];
const add = (level, rule, node, message) => findings.push({ level, rule, node: node || null, message });

let wf;
try { wf = JSON.parse(raw); } catch (e) {
  console.log(JSON.stringify({ verdict: 'fail', findings: [{ level: 'fail', rule: 'invalid-json', node: null, message: 'File is not valid JSON: ' + e.message }] }, null, 2));
  process.exit(1);
}
// n8n exports are either the workflow object or wrapped in { workflow: {...} } / array
if (Array.isArray(wf)) wf = wf[0] || {};
if (wf.workflow && typeof wf.workflow === 'object') wf = wf.workflow;

const nodes = Array.isArray(wf.nodes) ? wf.nodes : null;
if (!nodes) add('fail', 'no-nodes', null, 'No "nodes" array. This does not look like an n8n workflow export.');
const list = nodes || [];
const names = new Set();
const seen = new Set();

const SECRET_PATTERNS = [
  [/sk-[A-Za-z0-9_-]{20,}/, 'OpenAI-style API key'],
  [/sk-ant-[A-Za-z0-9_-]{20,}/, 'Anthropic API key'],
  [/AIza[A-Za-z0-9_-]{30,}/, 'Google API key'],
  [/ghp_[A-Za-z0-9]{30,}/, 'GitHub personal access token'],
  [/xox[baprs]-[A-Za-z0-9-]{10,}/, 'Slack token'],
  [/AKIA[A-Z0-9]{16}/, 'AWS access key id'],
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----/, 'private key'],
  [/Bearer\s+[A-Za-z0-9._-]{20,}/, 'hardcoded Bearer token'],
];
const SECRET_FIELD = /(api[_-]?key|secret|password|passwd|token|authorization)/i;
const PLACEHOLDER = /(\{\{.*\}\}|your[_-]|xxx+|placeholder|example|changeme|\*\*\*|REDACTED)/i;

const leakSeen = new Set();
function scanSecrets(value, nodeName, path) {
  if (typeof value === 'string') {
    for (const [re, label] of SECRET_PATTERNS)
      if (re.test(value) && !leakSeen.has(nodeName + path)) { leakSeen.add(nodeName + path); add('fail', 'credential-leak', nodeName, `${label} hardcoded at ${path}. Anyone with this file has the credential.`); }
    return;
  }
  if (Array.isArray(value)) return value.forEach((v, i) => scanSecrets(v, nodeName, `${path}[${i}]`));
  if (value && typeof value === 'object')
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === 'string' && v.length >= 12 && SECRET_FIELD.test(k) && !PLACEHOLDER.test(v) && !v.startsWith('=') && !leakSeen.has(nodeName + path + '.' + k)) {
        leakSeen.add(nodeName + path + '.' + k);
        add('fail', 'credential-leak', nodeName, `Field "${k}" at ${path} holds a literal secret value. Use n8n credentials instead.`);
      }
      scanSecrets(v, nodeName, `${path}.${k}`);
    }
}

let triggers = 0, schedulePerDay = 0, aiNodes = 0, httpNodes = 0;
const AI_TYPES = /(openAi|anthropic|gemini|lmChat|agent|chainLlm|embeddings)/i;

for (const n of list) {
  const name = n.name || '(unnamed)';
  if (!n.name) add('warn', 'unnamed-node', name, 'Node has no name.');
  if (seen.has(name)) add('fail', 'duplicate-node-name', name, `Duplicate node name "${name}" breaks connections on import.`);
  seen.add(name); names.add(name); if (n.id) names.add(n.id);
  if (!n.type) { add('fail', 'missing-node-type', name, 'Node has no "type". It will not import.'); continue; }
  if (n.typeVersion === undefined) add('warn', 'missing-type-version', name, `Node "${name}" (${n.type}) has no typeVersion; import may pick a different version than intended.`);
  if (n.disabled) add('warn', 'disabled-node', name, `Node "${name}" is disabled. If this is production, part of the flow silently does nothing.`);
  if (/trigger|webhook/i.test(n.type)) triggers++;
  if (/scheduleTrigger/i.test(n.type)) {
    const rule = n.parameters?.rule?.interval?.[0];
    if (rule?.field === 'minutes' && rule.minutesInterval) schedulePerDay += Math.round(1440 / rule.minutesInterval);
    else if (rule?.field === 'hours' && rule.hoursInterval) schedulePerDay += Math.round(24 / rule.hoursInterval);
    else schedulePerDay += 1;
  }
  if (/webhook/i.test(n.type) && !/respondToWebhook/i.test(n.type)) {
    const auth = n.parameters?.authentication;
    if (!auth || auth === 'none') add('warn', 'webhook-no-auth', name, `Webhook "${name}" has no authentication. Anyone who finds the URL can trigger this workflow.`);
  }
  if (AI_TYPES.test(n.type)) aiNodes++;
  if (/httpRequest/i.test(n.type)) {
    httpNodes++;
    const p = n.parameters || {};
    if (!p.options?.timeout && !p.timeout) add('warn', 'http-no-timeout', name, `HTTP node "${name}" has no timeout; a hung API can stall executions.`);
    if (n.retryOnFail !== true) add('warn', 'http-no-retry', name, `HTTP node "${name}" has no retry on fail; one transient error kills the run.`);
  }
  if (n.continueOnFail === true && !n.onError)
    add('warn', 'silent-failure', name, `Node "${name}" continues on fail with no error output handling; failures pass silently.`);
  // expressions missing leading =
  const CODE_KEYS = new Set(['jsCode','functionCode','code','pythonCode']);
  const hasBadExpr = (v) => typeof v === 'string' ? (v.includes('{{') && !v.trimStart().startsWith('=')) :
    Array.isArray(v) ? v.some(hasBadExpr) :
    v && typeof v === 'object' ? Object.entries(v).some(([k, x]) => !CODE_KEYS.has(k) && hasBadExpr(x)) : false;
  if (hasBadExpr(n.parameters || {}))
    add('warn', 'expression-missing-equals', name, `Node "${name}" has a {{ }} expression without the leading "=". n8n treats it as plain text.`);
  scanSecrets(n.parameters || {}, name, 'parameters');
  scanSecrets(n.credentials || {}, name, 'credentials');
  // Prototype-pollution field paths (n8n advisory GHSA-wmc2-39vm-5q69,
  // 2026-12-10): Rename Keys / Aggregate / Edit Fields / Merge followed
  // inherited members, so a field path naming __proto__, constructor or
  // prototype could reach Object.prototype on unpatched instances
  // (fixed in 1.123.106 / 2.50.9 / 3.5.6 / 3.6.1). A hit is not proof
  // of an attack — it is a path to review and a reason to patch.
  const POLLUTION_SEGMENTS = new Set(['__proto__', 'constructor', 'prototype']);
  const scanPaths = (v, path) => {
    if (typeof v === 'string') {
      const segs = v.split(/[.\[\]]+/).filter(Boolean);
      if (segs.some(s => POLLUTION_SEGMENTS.has(s)))
        add('warn', 'prototype-pollution-path', name, `Field path "${v}" at ${path} names __proto__/constructor/prototype. On unpatched n8n (before 1.123.106 / 2.50.9 / 3.5.6 / 3.6.1) transformation nodes could follow it to Object.prototype (GHSA-wmc2-39vm-5q69). Review the path and patch the instance.`);
      return;
    }
    if (Array.isArray(v)) return v.forEach((x, i) => scanPaths(x, `${path}[${i}]`));
    if (v && typeof v === 'object')
      for (const [k, x] of Object.entries(v)) {
        if (POLLUTION_SEGMENTS.has(k))
          add('warn', 'prototype-pollution-path', name, `Key "${k}" at ${path} is a prototype-pollution segment. Review it and patch n8n (GHSA-wmc2-39vm-5q69, fixed in 1.123.106 / 2.50.9 / 3.5.6 / 3.6.1).`);
        if (!CODE_KEYS.has(k)) scanPaths(x, `${path}.${k}`);
      }
  };
  if (POLLUTION_SEGMENTS.has(name))
    add('warn', 'prototype-pollution-path', name, `Node name "${name}" is a prototype-pollution segment. Rename it and patch n8n (GHSA-wmc2-39vm-5q69).`);
  scanPaths(n.parameters || {}, 'parameters');
}

if (list.length && triggers === 0)
  add('warn', 'no-trigger', null, 'No trigger node found. This workflow can only run manually.');
if (!wf.settings?.errorWorkflow)
  add('warn', 'no-error-workflow', null, 'No error workflow set. When this fails in production, nobody gets told.');

// connections referencing missing nodes
const conns = wf.connections || {};
for (const [from, outs] of Object.entries(conns)) {
  if (!names.has(from)) add('fail', 'broken-connection', from, `Connections start at "${from}", which is not a node. Import will break or drop them.`);
  for (const group of Object.values(outs || {}))
    for (const arr of group || [])
      for (const c of arr || [])
        if (c.node && !names.has(c.node))
          add('fail', 'broken-connection', c.node, `Connection points to "${c.node}", which does not exist.`);
}

const fails = findings.filter(f => f.level === 'fail').length;
const verdict = fails ? 'fail' : findings.length ? 'warn' : 'pass';
const report = {
  verdict,
  nodes: list.length,
  findings,
  estimate: {
    note: 'Estimate only, derived from the workflow JSON. Not a bill.',
    scheduledExecutionsPerDay: schedulePerDay,
    scheduledExecutionsPerMonth: schedulePerDay * 30,
    aiNodes, httpNodes,
  },
};
if (flags.has('--fix')) {
  const { writeFileSync } = await import('node:fs');
  const fixes = [];
  const seenNames = new Set();
  const fixExpr = (v, nodeName, path) => {
    if (typeof v === 'string') {
      if (v.includes('{{') && !v.trimStart().startsWith('=')) { fixes.push(`${nodeName}: added missing "=" at ${path}`); return '=' + v; }
      return v;
    }
    if (Array.isArray(v)) return v.map((x, i) => fixExpr(x, nodeName, `${path}[${i}]`));
    if (v && typeof v === 'object') {
      const out = {};
      for (const [k, x] of Object.entries(v))
        out[k] = ['jsCode','functionCode','code','pythonCode'].includes(k) ? x : fixExpr(x, nodeName, `${path}.${k}`);
      return out;
    }
    return v;
  };
  for (const n of list) {
    if (n.name && seenNames.has(n.name)) {
      let i = 2; while (seenNames.has(`${n.name} ${i}`)) i++;
      fixes.push(`${n.name}: renamed duplicate to "${n.name} ${i}" (check its connections by hand)`);
      n.name = `${n.name} ${i}`;
    }
    if (n.name) seenNames.add(n.name);
    if (n.parameters) n.parameters = fixExpr(n.parameters, n.name || '(unnamed)', 'parameters');
    if (/httpRequest/i.test(n.type || '')) {
      n.parameters = n.parameters || {};
      n.parameters.options = n.parameters.options || {};
      if (!n.parameters.options.timeout && !n.parameters.timeout) { n.parameters.options.timeout = 10000; fixes.push(`${n.name}: set HTTP timeout 10000ms`); }
      if (n.retryOnFail !== true) { n.retryOnFail = true; n.maxTries = n.maxTries || 3; fixes.push(`${n.name}: enabled retry on fail (3 tries)`); }
    }
  }
  // redact leaked secrets (rotation still required — redaction is not rotation)
  let out = JSON.stringify(wf, null, 2);
  for (const [re, label] of SECRET_PATTERNS)
    if (re.test(out)) { out = out.replace(new RegExp(re.source, 'g'), 'REDACTED-ROTATE-THIS-KEY'); fixes.push(`redacted hardcoded ${label} (rotate the real key now)`); }
  const outFile = file.replace(/\.json$/, '') + '.fixed.json';
  writeFileSync(outFile, out + '\n');
  report.fixes = fixes; report.fixedFile = outFile;
}
if (flags.has('--report')) {
  const { writeFileSync } = await import('node:fs');
  const icon = { fail: '🔴', warn: '🟠' };
  const lines = [
    `# Workflow audit: ${wf.name || file}`, '',
    `**Verdict: ${verdict.toUpperCase()}** — ${list.length} nodes, ${findings.length} findings (${fails} must-fix).`, '',
    '## Findings', '',
    ...(findings.length ? findings.map(f => `- ${icon[f.level]} **${f.rule}**${f.node ? ` (${f.node})` : ''}: ${f.message}`) : ['- None. This workflow passed every check.']),
    '', '## Running cost estimate', '',
    `- Scheduled runs: ~${schedulePerDay}/day (~${schedulePerDay * 30}/month)`,
    `- AI nodes: ${aiNodes}, HTTP nodes: ${httpNodes}`,
    '- Estimate only, derived from the workflow file. Not a bill.', '',
    '---', 'Audited offline with a zero-dependency checker. No workflow data left this machine.',
  ];
  const reportFile = file.replace(/\.json$/, '') + '.report.md';
  writeFileSync(reportFile, lines.join('\n') + '\n');
  report.reportFile = reportFile;
}
console.log(JSON.stringify(report, null, 2));
process.exit(verdict === 'fail' ? 1 : 0);
