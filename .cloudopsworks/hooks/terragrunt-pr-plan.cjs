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
'use strict';
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {captureSavedPlan, summarizePlan, writePlanSummary, statusTable} = require('./terragrunt-plan-summary.cjs');

const ignored = f => /^(?:sample|\.github|\.claude|\.omx|tests)\//.test(f) ||
  f.startsWith('.cloudopsworks/boilerplate/') || /(?:^|\/)\.(?:terragrunt-cache|terraform)\//.test(f) ||
  /\.(?:md|rst)$/i.test(f);
const unitFile = f => !ignored(f) && path.posix.basename(f) === 'terragrunt.hcl';
const within = (file, dir) => dir === '.' || file === dir || file.startsWith(dir + '/');
function selectUnits(files, changed, removedConfigs) {
  const live = files.filter(unitFile).map(f => path.posix.dirname(f)).sort();
  const removed = new Set(removedConfigs.filter(unitFile).filter(f => !files.includes(f)).map(f => path.posix.dirname(f)));
  const selected = new Set();
  for (const file of changed.filter(f => !ignored(f))) {
    const enclosing = live.filter(unit => within(file, unit)).sort((a,b) => b.length-a.length)[0];
    if (enclosing && enclosing !== '.' && !file.startsWith('common/')) { selected.add(enclosing); continue; }
    // Shared/inherited HCL, inputs, tags, hooks or local module code can be read across directories.
    for (const unit of live) selected.add(unit);
  }
  return {units:[...selected].sort(), removed:[...removed].sort()};
}

async function trackedDir(root, unit) {
  const dir = path.resolve(root, unit);
  if ((dir !== root && !dir.startsWith(root + path.sep)) ||
      await fs.realpath(dir) !== dir || !(await fs.lstat(path.join(dir, 'terragrunt.hcl'))).isFile()) {
    throw new Error('Not a real unit');
  }
  return dir;
}

async function runPrPlans({exec, core, workspace, baseWorkspace, base, head}) {
  const rows = [];
  let tmp;
  try {
    if (![base,head].every(x => /^[0-9a-f]{40}$/.test(x))) throw new Error('Invalid commit');
    const git = async args => (await exec.getExecOutput('git',args,{cwd:workspace,silent:true})).stdout;
    if ((await git(['rev-parse','HEAD'])).trim() !== head) throw new Error('Unexpected checkout');
    const paths = async args => (await git(args)).split('\0').filter(Boolean);
    const range = base + '...' + head;
    const {units, removed} = selectUnits(await paths(['ls-files','-z']),
      await paths(['diff','--no-renames','--name-only','-z',range,'--']),
      await paths(['diff','--no-renames','--diff-filter=D','--name-only','-z',range,'--']));
    if (Buffer.byteLength(JSON.stringify(units)) < 50000) core.setOutput('units',JSON.stringify(units));
    tmp = await fs.mkdtemp(path.join(os.tmpdir(),'tg-pr-plans-'));
    const root = await fs.realpath(workspace);
    // A deleted unit cannot be planned at head. Plan its retirement against the
    // trusted base's real backend; never approve a deletion that still owns state.
    for (const [i,unit] of removed.entries()) {
      try {
        const control = await fs.realpath(baseWorkspace);
        const revision = await exec.getExecOutput('git',['rev-parse','HEAD'],{cwd:control,silent:true});
        if (control === root || path.basename(control) !== path.basename(root) || revision.stdout.trim() !== base) throw new Error();
        const cwd = await trackedDir(control,unit);
        const file = path.join(tmp,'retired-'+i+'.tfplan');
        const code = await captureSavedPlan(cwd,file,() => exec.exec('terragrunt',['--non-interactive','run','--','plan','-destroy','-refresh=false',
          '-detailed-exitcode','-input=false','-lock=false','-out='+file], {cwd,silent:true,ignoreReturnCode:true}));
        rows.push({unit,ok:code === 0,markdown:code === 0 ? 'Removed unit: the base configuration has an empty destroy plan.' :
          code === 2 ? 'Removed unit still has planned changes. Retire or move its state separately before deleting the configuration.' :
          'Could not verify the removed unit against its base configuration and state.'});
      } catch { rows.push({unit,ok:false,markdown:'No verifiable base checkout or state for the removed unit.'}); }
    }
    for (const [i, unit] of units.entries()) {
      let stage = 'unit directory';
      try {
        const unitDir = await trackedDir(root,unit);
        const planFile = path.join(tmp,String(i)+'.tfplan');
        const run = async args => {
          const code = await exec.exec('terragrunt',['--non-interactive',...args],{cwd:unitDir,silent:true,ignoreReturnCode:true});
          if (code !== 0) throw new Error();
        };
        stage = 'format check'; await run(['hcl','format','--check']);
        stage = 'validate'; await run(['run','--','validate','-no-color']);
        stage = 'plan';
        const code = await captureSavedPlan(unitDir,planFile,() => exec.exec('terragrunt',['--non-interactive','run','--','plan',
          '-input=false','-lock=false','-no-color','-out='+planFile],{cwd:unitDir,silent:true,ignoreReturnCode:true}));
        if (code !== 0) throw new Error();
        stage = 'saved-plan summary';
        if (!(await fs.lstat(planFile)).isFile()) throw new Error();
        const markdown = await summarizePlan({exec, unitDir, planFile});
        rows.push({unit,ok:true,markdown});
      } catch { rows.push({unit,ok:false,markdown:'Failed at '+stage+'. No raw plan data or diagnostics are published.'}); }
    }
  } catch { rows.push({unit:'Plan setup',ok:false,markdown:'Unable to discover units or prepare the checked-out revision.'}); }
  finally { if (tmp) await fs.rm(tmp,{recursive:true,force:true}); }
  await writePlanSummary({core,rows});
  core.setOutput('table',statusTable(rows,50000));
  if (rows.some(row => !row.ok)) core.setFailed('One or more Terragrunt plans failed. See the job summary.');
}
module.exports = {selectUnits,runPrPlans};
