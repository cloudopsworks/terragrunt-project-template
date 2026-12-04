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

const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {createHash} = require('node:crypto');
const test = require('node:test');
const {captureSavedPlan} = require('../.cloudopsworks/hooks/terragrunt-plan-summary.cjs');

const workflow = JSON.parse(execFileSync('yq', ['-o=json', '.', path.join(__dirname, '../.github/workflows/deploy.yml')], {encoding: 'utf8'}));
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
function script(job, step) {
  const source = workflow.jobs[job].steps.find(entry => entry.name === step).with.script;
  return new AsyncFunction('exec', 'core', 'context', 'github', 'require', 'process', source);
}
const dispatch = require('../.cloudopsworks/hooks/terragrunt-dispatch.cjs');
const {parseDispatch} = dispatch;
const workflowRequire = name => name === './.cloudopsworks/hooks/terragrunt-dispatch.cjs' ? dispatch : require(name);
const custom = script('custom', 'Run the requested command in the validated unit');
const currentBranch = script('preload', 'Require the current default branch commit');
const validate = script('preload', 'Validate environment, scope and operation arguments');
const plan = script('plan', 'Create saved plans and publish the redacted review summary');
const deploy = script('deploy', 'Run only the approved operation');

function fixture(t) {
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'iac-deploy-tests-')));
  t.after(() => fs.rmSync(root, {recursive: true, force: true}));
  const dir = path.join(root, 'workspace');
  const tmp = path.join(root, 'tmp');
  fs.mkdirSync(tmp);
  fs.mkdirSync(path.join(dir, '.cloudopsworks'), {recursive: true});
  fs.writeFileSync(path.join(dir, '.cloudopsworks/cloudopsworks-ci.yaml'), 'cd: {}\n');
  for (const unit of ['environments/dev/network', 'environments/production/network', 'sample/reference']) {
    fs.mkdirSync(path.join(dir, unit), {recursive: true});
    fs.writeFileSync(path.join(dir, unit, 'terragrunt.hcl'), 'locals {}\n');
  }
  fs.symlinkSync(path.join(dir, 'environments/production'), path.join(dir, 'environments/dev/linked'));
  const context = {sha: 'test-sha', runId: 7, ref: 'refs/heads/master', payload: {repository: {default_branch: 'master'}}, repo: {owner: 'example', repo: 'iac'}};
  const env = {
    GITHUB_WORKSPACE: dir, RUNNER_TEMP: tmp, GITHUB_RUN_ATTEMPT: '1', GITHUB_SERVER_URL: 'https://github.example',
    IAC_OPERATION: 'plan', IAC_SCOPE: 'environments/dev', IAC_TARGET: 'dev',
    IAC_ARGUMENTS: '[]',
  };
  const outputs = {};
  const core = {setOutput(name, value) { outputs[name] = value; },
    summary: {addHeading() { return this; }, addTable(rows) { this.rows = rows; return this; }, async write() {}}, notice() {}};
  const config = {
    dev: {env: 'dev'},
    production: {env: 'production'},
    shared: {env: 'shared', scopes: ['.']},
  };
  const readConfig = {getExecOutput: async (_command, args) => ({stdout: JSON.stringify(args[2] === '.cd.deployments' ? config : null)})};
  return {dir, tmp, context, env, outputs, core, config, readConfig};
}

test('untrusted refs and unprotected or stale default branches cannot reach credentialed jobs', async t => {
  const f = fixture(t);
  let protectedBranch = true;
  let sha = f.context.sha;
  let lookups = 0;
  const github = {rest: {repos: {getBranch: async () => {
    lookups += 1;
    return {data: {protected: protectedBranch, commit: {sha}}};
  }}}};
  await currentBranch(null, f.core, f.context, github);
  await assert.rejects(currentBranch(null, f.core, {...f.context, ref: 'refs/heads/feature'}, github), /default branch/);
  assert.equal(lookups, 1);
  protectedBranch = false;
  await assert.rejects(currentBranch(null, f.core, f.context, github), /protected default branch/);
  protectedBranch = true;
  sha = 'more-recent-sha';
  await assert.rejects(currentBranch(null, f.core, f.context, github), /protected default branch/);
  assert.equal(workflow.jobs.plan.environment.name, "${{ format('{0}-plan', needs.preload.outputs.target) }}");
  assert.equal(workflow.jobs.deploy.environment.name, '${{ needs.preload.outputs.target }}');
});

test('deployment scopes exclude other environments, the root unless explicit, samples, and symlinks', async t => {
  const f = fixture(t);
  const cases = [
    ['dev', 'environments/dev/network', null],
    ['dev', 'environments/production/network', /not authorized/],
    ['dev', '.', /not authorized/],
    ['dev', 'environments/dev../network', /not authorized/],
    ['dev', 'environments/dev/linked', /real in-repository/],
    ['shared', '.', null],
    ['shared', 'sample/reference', /Invalid working directory/],
    ['shared', '.github', /Invalid working directory/],
    ['shared', 'environments/dev/../production', /Invalid working directory/],
    ['missing', '.', /must be declared/],
    ['dev-plan', '.', /Invalid target/],
  ];
  const previous = process.cwd();
  process.chdir(f.dir);
  try {
    for (const [target, scope, error] of cases) {
      const env = {...f.env, IAC_TARGET: target, IAC_SCOPE: scope};
      const invocation = validate(f.readConfig, f.core, f.context, null, workflowRequire, {env});
      if (error) await assert.rejects(invocation, error);
      else {
        await invocation;
        assert.equal(f.outputs.scope, scope);
        assert.equal(f.outputs.target, target);
      }
    }
    f.config.dev.scopes = 'environments/dev';
    await assert.rejects(validate(f.readConfig, f.core, f.context, null, workflowRequire, {env: f.env}), /Invalid deployment scopes/);
  } finally {
    process.chdir(previous);
  }
});

test('public repositories cannot publish sensitive candidate binaries', async t => {
  const f = fixture(t);
  for (const op of ['apply','destroy']) {
    await assert.rejects(validate(f.readConfig, f.core, f.context, null, workflowRequire,
      {env:{...f.env,IAC_OPERATION:op}}),/Refusing to publish/);
  }
});

function sha(contents) { return createHash('sha256').update(contents).digest('hex'); }

test('manual destroy plans skip reference files, normalize legacy tfplan.out, and publish a safe summary', async t => {
  const f = fixture(t);
  const order = [];
  let summary;
  const env = {...f.env, IAC_OPERATION: 'destroy', IAC_ARGUMENTS:'["-target=module.api"]', IAC_TARGET: 'shared', IAC_SCOPE: '.'};
  const paths = ['environments/dev/network', 'environments/production/network', 'sample/reference'];
  const responses = {
    getExecOutput: async (bin, args, options) => {
      if (bin === 'git') return {stdout: paths.map(unit => `${unit}/terragrunt.hcl`).join('\0')};
      if (args[0] === 'find') {
        const discovered = args.includes('destroy') ? [...paths].reverse() : paths;
        return {exitCode: 0, stdout: JSON.stringify(discovered.map(entry => ({type: 'unit', path: entry})))};
      }
      assert.equal(options.silent, true);
      assert.ok(args.includes('--backend-require-bootstrap'));
      assert.ok(args.includes('-lock=false'));
      assert.ok(args.includes('-destroy'));
      assert.ok(args.includes('-target=module.api'));
      order.push(path.relative(f.dir, options.cwd));
      // Simulate a generated root that forces tfplan.out in its own unit.
      fs.writeFileSync(path.join(options.cwd, 'tfplan.out'), 'private binary plan');
      return {exitCode: 0, stdout: 'a private plan value'};
    },
  };
  function deps(id) {
    if (id !== './.cloudopsworks/hooks/terragrunt-plan-summary.cjs') return require(id);
    return {captureSavedPlan, summarizePlan: async ({planFile}) => {
      assert.equal(fs.readFileSync(planFile, 'utf8'), 'private binary plan');
      return '1 destroy';
    }, writePlanSummary: async ({rows}) => { summary = rows; }};
  }
  await plan(responses, f.core, f.context, null, deps, {env});
  assert.deepEqual(order, [paths[1], paths[0]]);
  assert.deepEqual(summary, order.map(unit => ({unit, ok: true, markdown: '1 destroy'})));
  assert.deepEqual(JSON.parse(f.outputs.manifest), {
    sha: f.context.sha, scope: '.', target: 'shared', operation: 'destroy',
    entries: order.map(unit => ({unit, sha256: sha('private binary plan')})),
  });
  assert.deepEqual(fs.readdirSync(path.join(f.tmp, 'iac-plans-7-1')), ['0.tfplan', '1.tfplan']);
  assert.ok(paths.every(unit => !fs.existsSync(path.join(f.dir, unit, 'tfplan.out'))));
});

test('a plan with no safe summary cannot provide a mutation artifact', async t => {
  const f = fixture(t);
  const env = {...f.env, IAC_OPERATION: 'apply'};
  const exec = {getExecOutput: async (bin, args) => {
    if (bin === 'git') return {stdout: 'environments/dev/network/terragrunt.hcl\0'};
    if (args[0] === 'find') return {exitCode: 0, stdout: '[{"type":"unit","path":"network"}]'};
    fs.writeFileSync(args.find(arg => arg.startsWith('-out=')).slice(5), 'private binary plan');
    return {exitCode: 0, stdout: 'a private plan value'};
  }};
  let summary;
  const deps = id => id !== './.cloudopsworks/hooks/terragrunt-plan-summary.cjs' ? require(id) : {
    captureSavedPlan,
    summarizePlan: async () => { throw new Error('A private diagnostic'); },
    writePlanSummary: async ({rows}) => { summary = rows; },
  };
  await assert.rejects(plan(exec, f.core, f.context, null, deps, {env}), /could not be planned or summarized/);
  assert.deepEqual(summary, [{unit: 'environments/dev/network', ok: false, markdown:'Failed at saved-plan summary.'}]);
  assert.equal(f.outputs.manifest, undefined);
  assert.equal(f.outputs.artifact, undefined);
});

test('all manifest files are verified before mutation; apply always passes one explicit saved plan', async t => {
  const f = fixture(t);
  const order = ['environments/production/network', 'environments/dev/network'];
  const bundle = path.join(f.tmp, 'iac-saved-plans-7-1');
  fs.mkdirSync(bundle);
  fs.writeFileSync(path.join(bundle, '0.tfplan'), 'first');
  fs.writeFileSync(path.join(bundle, '1.tfplan'), 'altered');
  const expected = {
    sha: f.context.sha, scope: '.', target: 'shared', operation: 'destroy',
    entries: [{unit: order[0], sha256: sha('first')}, {unit: order[1], sha256: sha('second')}],
  };
  const env = {...f.env, IAC_OPERATION: 'destroy', IAC_TARGET: 'shared', IAC_SCOPE: '.', IAC_MANIFEST: JSON.stringify(expected)};
  const calls = [];
  const exec = {getExecOutput: async (_bin, args, options) => {
    calls.push([path.relative(f.dir, options.cwd), args.slice(args.indexOf('--') + 1)]);
    return {exitCode: 0};
  }};
  const invoke = () => deploy(exec, f.core, f.context, null, require, {env});
  await assert.rejects(invoke(), /missing, altered/);
  assert.deepEqual(calls, []);
  fs.writeFileSync(path.join(bundle, '1.tfplan'), 'second');
  env.IAC_MANIFEST = JSON.stringify({...expected, sha: 'stale'});
  await assert.rejects(invoke(), /not bound/);
  assert.deepEqual(calls, []);
  env.IAC_MANIFEST = JSON.stringify(expected);
  await invoke();
  assert.deepEqual(calls, order.map((unit, i) => [unit, ['apply', '-input=false', path.join(bundle, `${i}.tfplan`)]]));
});

test('free-text dispatch routes only apply/destroy through protected deployment', () => {
  const field = workflow.on.workflow_dispatch.inputs.action;
  assert.equal(field.type, 'string');
  assert.equal(field.default, 'plan');
  assert.equal(field.options, undefined);
  assert.equal(workflow.jobs.custom.environment, undefined);
  assert.equal(workflow.jobs.custom.needs, 'preload');
  assert.match(workflow.jobs.custom.if, /outputs.operation == 'custom'/);
  assert.match(workflow.jobs.deploy.if, /\"apply\",\"destroy\"/);
  assert.doesNotMatch(workflow.jobs.deploy.if, /custom|import|force-unlock/);
  for (const op of ['plan','apply','destroy']) {
    assert.deepEqual(parseDispatch('run -- '+op+' -target=module.api'), {operation:op,args:['-target=module.api']});
  }
  for (const line of ['apply other.tfplan', 'plan -out=other', 'run --all apply', "import 'unclosed"]) {
    assert.throws(() => parseDispatch(line));
  }
});

test('custom commands and imports execute directly as literal arguments in the selected unit', async t => {
  const f = fixture(t);
  const calls = [];
  const cmd = {exec: async (bin, argv, opts) => {
    assert.equal(bin,'terragrunt');
    calls.push([opts.cwd,argv.slice(argv.indexOf('--') + 1)]);
  }};
  const address = 'module.group["with spaces"].azurerm_example.app';
  const id = '/subscriptions/demo/resourceGroups/with spaces';
  const unit = 'environments/dev/network';
  for (const [input,expected] of [
    [`import '${address}' '${id}'`, ['import',address,id]],
    [`import ${address} '${id}'`, ['import',address,id]],
    ['force-unlock -force lock-id',['force-unlock','-force','lock-id']],
    ['state mv -dry-run terraform_data.old terraform_data.new',['state','mv','-dry-run','terraform_data.old','terraform_data.new']],
  ]) {
    const request = parseDispatch(input);
    assert.equal(request.operation, 'custom');
    await custom(cmd,f.core,f.context,null,workflowRequire,{env:{...f.env,IAC_SCOPE:unit,IAC_ARGUMENTS:JSON.stringify(request.args)}});
    assert.deepEqual(calls.at(-1),[unit,expected]);
  }
  assert.deepEqual(dispatch.customArgv(parseDispatch('hcl validate').args), ['--non-interactive','hcl','validate']);
});

test('an inline import reaches real OpenTofu with a quoted instance key (local state)', async t => {
  for (const tool of ['terragrunt','tofu']) {
    try { execFileSync('which',[tool],{stdio:'ignore'}); } catch { t.skip(tool+' not installed'); return; }
  }
  const f = fixture(t);
  const cwd = path.join(f.dir,'environments/dev/network');
  fs.writeFileSync(path.join(cwd,'backend.tf'), 'terraform {\n  backend "local" {\n    path = '+JSON.stringify(path.join(f.tmp,'unit.tfstate'))+'\n  }\n}\n');
  fs.writeFileSync(path.join(cwd,'main.tf'),'resource "terraform_data" "demo" { for_each = toset(["with space"]) }\n');
  const opts = {cwd,encoding:'utf8',env:{...process.env,TG_TF_PATH:'tofu',TF_INPUT:'false',CHECKPOINT_DISABLE:'1'},stdio:['ignore','pipe','pipe']};
  execFileSync('tofu',['init','-input=false'],opts);
  const address = 'terraform_data.demo["with space"]';
  const request = parseDispatch(`import '${address}' 96d7fcfe-06f9-4c47-ba0e-000000000001`);
  const exec = {exec:async (bin,args,options) => execFileSync(bin,args,{...opts,cwd:options.cwd})};
  await custom(exec,f.core,f.context,null,workflowRequire,{env:{...f.env,IAC_SCOPE:cwd,IAC_ARGUMENTS:JSON.stringify(request.args)}});
  assert.equal(execFileSync('tofu',['state','list'],opts).trim(),address);
});
