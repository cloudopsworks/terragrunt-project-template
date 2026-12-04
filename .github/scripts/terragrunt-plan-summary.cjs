/*
##
# (c) 2021-2026
#     Cloud Ops Works LLC - https://cloudops.works/
#     Find us on:
#       GitHub: https://github.com/cloudopsworks
#       WebSite: https://cloudops.works
#     Distributed Under Apache v2.0 License
#
*/
// Shared by PR and manual plans. Never give a formatter (or GitHub) raw state,
// input/output values, module addresses, or for_each keys.
'use strict';
const path = require('node:path');
const fs = require('node:fs/promises');

// Some rendered root.hcl files supply their own -out=tfplan.out. Accept
// exactly one freshly written binary, and leave no candidate in the checkout.
async function captureSavedPlan(unitDir, planFile, plan) {
  const legacy = path.join(unitDir, 'tfplan.out');
  const stat = async file => {
    try { return await fs.lstat(file); } catch (err) { if (err.code !== 'ENOENT') throw err; }
  };
  if (await stat(legacy) || await stat(planFile)) throw new Error('Refusing to reuse an existing plan');
  try {
    const code = await plan();
    if (code !== 0) return code;
    const [direct, fallback] = await Promise.all([stat(planFile), stat(legacy)]);
    if (direct ? (!direct.isFile() || fallback) : !fallback?.isFile()) throw new Error('Expected one new regular plan file');
    if (!direct) await fs.copyFile(legacy, planFile, fs.constants.COPYFILE_EXCL);
    return code;
  } finally {
    const file = await stat(legacy);
    if (file?.isFile() || file?.isSymbolicLink()) await fs.unlink(legacy);
  }
}

const identifier = /^[a-zA-Z_][a-zA-Z0-9_-]*$/;
const supported = new Set(['no-op', 'read', 'create', 'update', 'delete', 'forget', 'create,delete', 'delete,create', 'create,forget']);
function projectForSummary(plan) {
  if (!/^1\./.test(plan?.format_version) || plan.errored || plan.complete === false ||
      (!plan.planned_values && !plan.configuration && !plan.resource_changes && !plan.output_changes) ||
      (plan.resource_changes !== undefined && !Array.isArray(plan.resource_changes))) {
    throw new Error('Incomplete or unsupported plan');
  }
  const counts = new Map();
  const resource_changes = (plan.resource_changes ?? []).map(r => {
    const actions = r.change?.actions;
    if (!Array.isArray(actions) || !supported.has(actions.join(',')) ||
        !identifier.test(r.type ?? '') || !identifier.test(r.name ?? '') ||
        !['managed','data','ephemeral'].includes(r.mode)) throw new Error('Unsupported plan change');
    const kind = actions.join(' → ');
    counts.set(kind, (counts.get(kind) || 0) + 1);
    return {mode:r.mode, type:r.type, name:r.name, address:(r.mode === 'data' ? 'data.' : '') + r.type + '.' + r.name, change:{actions}};
  });
  // Outputs can change even if no resource changes. Count them without exposing their names.
  for (const output of Object.values(plan.output_changes ?? {})) {
    if (!Array.isArray(output.actions) || !supported.has(output.actions.join(','))) throw new Error('Unsupported output change');
    if (output.actions.join() !== 'no-op') counts.set('changed outputs', (counts.get('changed outputs') || 0) + 1);
  }
  for (const r of plan.resource_changes ?? []) {
    if (r.change.importing) counts.set('imports', (counts.get('imports') || 0) + 1);
    if (r.previous_address) counts.set('moves', (counts.get('moves') || 0) + 1);
  }
  return {safe:{format_version:'1.2', resource_changes}, counts};
}

async function summarizePlan({exec, unitDir, planFile}) {
  if (!path.isAbsolute(unitDir) || !path.isAbsolute(planFile)) throw new Error('Expected absolute plan paths');
  // silent prevents both JSON and tool diagnostics (which can contain secrets) from entering the job log.
  const show = await exec.getExecOutput('terragrunt', ['--non-interactive', 'run', '--', 'show', '-json', planFile],
    {cwd:unitDir, silent:true, ignoreReturnCode:true});
  if (show.exitCode !== 0) throw new Error('Could not read saved plan');
  const {safe, counts} = projectForSummary(JSON.parse(show.stdout));
  const totals = [...counts].map(([kind,n]) => kind + ': ' + n).join(' · ');
  if (!safe.resource_changes.some(c => c.change.actions.join() !== 'no-op')) return (totals ? totals + '\n\n' : '') + 'No resource create, update or delete actions.';
  const formatted = await exec.getExecOutput('tf-summarize', ['-md'], {
    cwd:unitDir, silent:true, ignoreReturnCode:true, input:Buffer.from(JSON.stringify(safe))
  });
  if (formatted.exitCode !== 0 || !formatted.stdout.trim()) throw new Error('Could not format plan');
  // Keep the useful totals even when a plan is too large for a GitHub summary.
  const lines = formatted.stdout.trim().split('\n');
  return totals + '\n\n' + lines.slice(0, 52).join('\n') + (lines.length > 52 ? '\n\nAdditional resource rows omitted.' : '');
}

function label(s) {
  return String(s).replace(/[&<>|`\r\n]/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','|':'&#124;','`':'&#96;','\r':' ','\n':' '})[ch]);
}
function statusTable(rows, limit = 750000) {
  if (!rows.length) return 'No affected Terragrunt units to plan.';
  const lines = ['| Terragrunt unit | Plan |', '| --- | --- |'];
  let bytes = Buffer.byteLength(lines.join('\n'));
  for (const [i,row] of rows.entries()) {
    const line = '| <code>' + label(row.unit) + '</code> | ' + (row.ok ? 'OK' : 'Failed') + ' |';
    bytes += 1 + Buffer.byteLength(line);
    if (bytes > limit - 100) { lines.push('', (rows.length-i)+' additional unit rows omitted (size limit).'); break; }
    lines.push(line);
  }
  return lines.join('\n');
}
async function writePlanSummary({core, rows}) {
  const table = statusTable(rows);
  // GitHub limits each step summary to 1 MiB. Show the complete pass/fail count even if details are truncated.
  let body = '## Terragrunt plans\n\n' + rows.filter(r => r.ok).length + ' OK · ' + rows.filter(r => !r.ok).length + ' Failed\n\n';
  body += table;
  for (const row of rows) {
    if (!row.markdown) continue;
    const section = '\n\n### <code>' + label(row.unit) + '</code>\n\n' + row.markdown;
    if (Buffer.byteLength(body) + Buffer.byteLength(section) > 900000) { body += '\n\nAdditional unit details omitted.'; break; }
    body += section;
  }
  await core.summary.addRaw(body + '\n').write();
  return table;
}
module.exports = {captureSavedPlan, projectForSummary, summarizePlan, statusTable, writePlanSummary};
