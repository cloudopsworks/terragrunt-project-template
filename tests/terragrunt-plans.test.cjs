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
const {test} = require('node:test');
const assert = require('node:assert/strict');
const {execFileSync,spawn} = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const {selectUnits, runPrPlans} = require('../.cloudopsworks/hooks/terragrunt-pr-plan.cjs');
const {projectForSummary, summarizePlan, writePlanSummary, statusTable} = require('../.cloudopsworks/hooks/terragrunt-plan-summary.cjs');

function mkCore(){
  let text = '';
  return {summary:{addRaw(s){text+=s;return this;},async write(){}},text:()=>text,
    outputs:{},setOutput(k,v){this.outputs[k]=v},setFailed(reason){this.failed=reason}};
}
test('select direct units, expand shared edits, ignore reference examples and identify deleted units',()=>{
  const files=['env/dev/a/terragrunt.hcl','env/prod/b/terragrunt.hcl','sample/c/terragrunt.hcl'];
  assert.deepEqual(selectUnits(files,['env/dev/a/inputs.yaml'],[]),{units:['env/dev/a'],removed:[]});
  assert.deepEqual(selectUnits(files,['root.hcl','env/globals.yaml'],[]).units,['env/dev/a','env/prod/b']);
  assert.deepEqual(selectUnits(files,['common/network.tf'],[]).units,['env/dev/a','env/prod/b']);
  assert.deepEqual(selectUnits(['terragrunt.hcl',...files],['root.hcl'],[]).units,['.','env/dev/a','env/prod/b']);
  assert.deepEqual(selectUnits(files,['README.md','sample/c/inputs.yaml'],[]).units,[]);
  assert.deepEqual(selectUnits(files,[],['env/dev/old/terragrunt.hcl']).removed,['env/dev/old']);
});
test('redact before formatting: outputs, prior state, instance keys and values never reach the formatter', async ()=>{
  const mark='PRIVATE_CANARY';
  const r={mode:'managed',type:'azurerm_key_vault',name:'this',address:'module.'+mark+'.vault["'+mark+'"]',
    change:{actions:['delete','create'],before:{secret:mark},after:{password:mark}}};
  const raw={format_version:'1.2',prior_state:{secrets:mark},variables:{mark},output_changes:{key:{actions:['update'],after:mark}},resource_changes:[r]};
  const {safe,counts}=projectForSummary(raw); assert.equal(counts.get('delete → create'),1);
  assert.ok(!JSON.stringify(safe).includes(mark));assert.equal(counts.get('changed outputs'),1);
  const exec={async getExecOutput(cmd,args,options){
    assert.equal(options.silent,true);
    if(cmd==='terragrunt') return {stdout:JSON.stringify(raw),exitCode:0};
    assert.equal(cmd,'tf-summarize'); assert.deepEqual(args,['-md']);
    assert.deepEqual(JSON.parse(options.input.toString()),safe);
    return {stdout:'| CHANGE | RESOURCE |',exitCode:0};
  }};
  assert.match(await summarizePlan({exec,unitDir:'/unit',planFile:'/tmp/saved.tfplan'}),/delete → create: 1/);
  for(const data of [{...raw,errored:true},{...raw,complete:false},{format_version:'2.0'}])assert.throws(()=>projectForSummary(data));
  const core=mkCore();await writePlanSummary({core,rows:[{unit:'a|b<script>',ok:false}]});
  assert.match(core.text(),/a&#124;b&lt;script&gt;/);assert.doesNotMatch(core.text(),/<script>/);assert.match(statusTable([]),/No affected/);
});
function runner(engine) {
  const getExecOutput = (cmd,args,opts) => new Promise((resolve,reject)=>{
    const p=spawn(cmd,args,{cwd:opts.cwd,env:{...process.env,TG_TF_PATH:engine,TF_IN_AUTOMATION:'true',TF_INPUT:'false',CHECKPOINT_DISABLE:'1',TG_LOG_DISABLE:'true'}});
    const out=[],err=[];p.stdout.on('data',b=>out.push(b));p.stderr.on('data',b=>err.push(b));p.on('error',reject);
    p.on('close',code=>{
      if(code&&!opts.ignoreReturnCode)return reject(new Error(cmd+' returned '+code));
      resolve({exitCode:code,stdout:Buffer.concat(out).toString(),stderr:Buffer.concat(err).toString()});
    });p.stdin.end(opts.input);
  });
  return {getExecOutput,exec:async(...args)=>(await getExecOutput(...args)).exitCode};
}
for(const engine of ['terraform','tofu']) test('real per-unit plans, mixed failures and shared-input fanout ('+engine+')',async t=>{
  for(const tool of [engine,'terragrunt','tf-summarize']){
    try{execFileSync('which',[tool]);}catch{t.skip('not installed: '+tool);return;}
  }
  const d=await fs.mkdtemp(path.join(os.tmpdir(),'tg-pr-test-'));t.after(()=>fs.rm(d,{recursive:true,force:true}));
  const git=(...args)=>execFileSync('git',args,{cwd:d,encoding:'utf8'}).trim();
  git('init','-q');git('config','user.name','offline test');git('config','user.email','offline@example.invalid');
  // This root option also appears in generated consumers; ensure the explicit per-unit plan file wins.
  for(const unit of ['a-bad','z-good']){
    await fs.mkdir(path.join(d,unit));
    await fs.writeFile(path.join(d,unit,'terragrunt.hcl'),'terraform {\n  extra_arguments "plan_file" {\n    commands  = ["plan"]\n    arguments = ["-out=${get_terragrunt_dir()}/tfplan.out"]\n  }\n}\n');
    await fs.writeFile(path.join(d,unit,'main.tf'),'resource "terraform_data" "fixture" { input = "PRIVATE_CANARY" }\n');
  }
  git('add','.');git('commit','-qm','base');const base=git('rev-parse','HEAD');
  await fs.writeFile(path.join(d,'a-bad/main.tf'),'deliberate invalid Terraform fixture\n');
  await fs.writeFile(path.join(d,'global-inputs.yaml'),'example: true\n');git('add','.');git('commit','-qm','head');
  const core=mkCore();await runPrPlans({exec:runner(engine),core,workspace:d,base,head:git('rev-parse','HEAD')});
  assert.match(core.outputs.table,/a-bad<\/code> \| Failed/);assert.match(core.outputs.table,/z-good<\/code> \| OK/,core.text());
  assert.ok(core.failed);assert.match(core.text(),/terraform_data\.fixture/);assert.doesNotMatch(core.text(),/PRIVATE_CANARY/);
});

test('PR workflow uses the deployment repo basename, a trusted base helper, and a required result even on skipped plans',()=>{
  const file=path.join(__dirname,'../.github/workflows/plan.yml');
  const flow=JSON.parse(execFileSync('yq',['-o=json','.',file],{encoding:'utf8'}));
  const {preload,plan,result}=flow.jobs;
  assert.deepEqual(Object.keys(flow.on),['pull_request']);
  assert.match(preload.if,/head.repo.full_name == github.repository/);
  assert.equal(plan.environment,'iac-pr-plan');
  const [control,source]=plan.steps.filter(s=>s.uses?.startsWith('actions/checkout@'));
  assert.match(control.with.ref,/base.sha/); assert.match(source.with.ref,/head.sha/);
  assert.equal(control.with.path,'.plan-tools/'+source.with.path);
  assert.equal(source.with.path,'${{ github.event.repository.name }}');
  const stage=plan.steps.find(s=>s.id==='plans');
  assert.equal(stage.env.SOURCE_DIR,source.with.path);
  assert.equal(stage.env.TG_BACKEND_REQUIRE_BOOTSTRAP,'true');
  assert.equal(stage.env.TG_DISABLE_BUCKET_UPDATE,'true');
  assert.match(stage.with.script,/require\(path.join\(baseWorkspace,/);
  assert.doesNotMatch(JSON.stringify(plan),/secrets\.(BOT_TOKEN|DEPLOY)|git push/);
  assert.equal(stage.env.GH_TOKEN,'${{ github.token }}');
  const labels=flow.jobs.label_autoapprove;
  assert.equal(labels.environment,undefined);
  assert.equal(labels.steps[0].with['github-token'],'${{ secrets.BOT_TOKEN }}');
  assert.equal(flow.jobs.path_labels.steps[0].with['repo-token'],'${{ secrets.BOT_TOKEN }}');
  const deploy=JSON.parse(execFileSync('yq',['-o=json','.',path.join(path.dirname(file),'deploy.yml')],{encoding:'utf8'}));
  for(const workflow of [flow,deploy]){
    const tokens=[...JSON.stringify(workflow).matchAll(/secrets\.(\w*TOKEN)\b/g)].map(m=>m[1]);
    assert.deepEqual([...new Set(tokens.filter(x=>!x.endsWith('AWS_SESSION_TOKEN')))],['BOT_TOKEN']);
  }
  assert.ok(result.needs.includes('fork'));
  assert.match(result.steps.at(-1).if,/needs.plan.result != 'success'/);
});

test('removed units: original state with resources fails; an empty retirement plan passes', async t=>{
  for(const tool of ['terragrunt','tofu']){
    try {execFileSync('which',[tool]);} catch {t.skip('not installed: '+tool);return;}
  }
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'tg-retire-test-'));t.after(()=>fs.rm(dir,{recursive:true,force:true}));
  const headDir=path.join(dir,'head','infra'),baseDir=path.join(dir,'base','infra');
  await fs.mkdir(headDir,{recursive:true});await fs.mkdir(path.dirname(baseDir),{recursive:true});
  const git=(...args)=>execFileSync('git',args,{cwd:headDir,encoding:'utf8'}).trim();
  git('init','-q');git('config','user.name','offline test');git('config','user.email','offline@example.invalid');
  for(const unit of ['empty','live']){
    const cwd=path.join(headDir,unit);await fs.mkdir(cwd);
    await fs.writeFile(path.join(cwd,'terragrunt.hcl'),'');
    await fs.writeFile(path.join(cwd,'main.tf'),'resource "terraform_data" "hold" {}\n');
  }
  git('add','.');git('commit','-qm','base');const base=git('rev-parse','HEAD');
  execFileSync('git',['clone','-q',headDir,baseDir]);
  // Seed only a built-in terraform_data object in a disposable LOCAL state; no cloud provider.
  const exec=runner('tofu');
  const live={cwd:path.join(baseDir,'live')};
  await exec.exec('tofu',['init','-input=false'],live);
  await exec.exec('tofu',['apply','-auto-approve','-input=false'],live);
  git('rm','-rq','empty','live');git('commit','-qm','remove');
  const core=mkCore();await runPrPlans({exec,core,workspace:headDir,baseWorkspace:baseDir,base,head:git('rev-parse','HEAD')});
  assert.match(core.outputs.table,/empty<\/code> \| OK/,core.text());
  assert.match(core.outputs.table,/live<\/code> \| Failed/,core.text());
  assert.match(core.text(),/still has planned changes/);
  assert.ok(core.failed);
  assert.match((await exec.getExecOutput('tofu',['state','list'],live)).stdout,/terraform_data.hold/);
});
