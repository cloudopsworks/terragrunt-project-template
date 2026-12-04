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

// Parse one dispatch field into argv, not a shell program. Use single quotes
// around resource addresses with quoted keys, as on the Terraform CLI.
function words(input) {
  if (typeof input !== 'string' || !input.trim() || input.length > 4096 || /[\x00-\x1f\x7f]/u.test(input)) {
    throw new Error('Enter a single-line Terragrunt operation.');
  }
  const args = [];
  let word = '', quote = '', active = false;
  for (let i = 0; i < input.length; i++) {
    const c = input[i];
    // In form input, module.api["blue"] is an HCL address, not shell quoting.
    if (!quote && c === '[' && input[i + 1] === '"') {
      const key = input.slice(i).match(/^\["(?:\\.|[^"\\])*"\]/u);
      if (key) { word += key[0]; i += key[0].length - 1; active = true; continue; }
    }
    if (quote && c === quote) { quote = ''; continue; }
    if (!quote && (c === "'" || c === '"')) { quote = c; active = true; continue; }
    if (c === '\\' && quote !== "'") {
      if (++i === input.length) throw new Error('Incomplete escape in action.');
      word += input[i]; active = true; continue;
    }
    if (!quote && c === ' ') {
      if (active) args.push(word);
      word = ''; active = false; continue;
    }
    word += c; active = true;
  }
  if (quote) throw new Error('Unclosed quote in action.');
  if (active) args.push(word);
  return args;
}

function parseDispatch(input) {
  const argv = words(input);
  // Accept the explicit engine spelling as well as "import ADDRESS ID".
  if (argv[0] === 'run' && argv[1] === '--') argv.splice(0, 2);
  const [operation, ...args] = argv;
  if (!/^[a-z][a-z0-9-]*$/.test(operation || '') ||
      ['run','exec','run-all','apply-all','destroy-all','stack'].includes(operation)) {
    throw new Error('Use a direct, single-unit command; use apply or destroy for deployment.');
  }
  if (['apply','destroy','plan'].includes(operation)) {
    // These arguments go to PLAN only. Never accept an alternate plan binary,
    // output file or backend; the deploy step applies only the reviewed binary.
    for (const arg of args) {
      if (/^-(target|var|parallelism|lock-timeout)=.+$/u.test(arg) ||
          /^-var-file=(?:[a-zA-Z0-9_-][a-zA-Z0-9._-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9._-]*$/u.test(arg) ||
          (operation !== 'destroy' && /^-replace=.+$/u.test(arg)) ||
          (operation === 'plan' && arg === '-destroy') || ['-refresh=false','-no-color'].includes(arg)) continue;
      throw new Error('Unsupported saved-plan argument: use planning options, not a plan file or output path.');
    }
    return {operation, args};
  }
  // The engine validates its own commands and flags. No second command catalog
  // and no shell evaluation. The workflow owns the working directory.
  if (args.some(a => /^--?(?:chdir|working-dir|config|tf-path|terragrunt-(?:working-dir|config|tfpath))(?:=|$)/.test(a))) {
    throw new Error('Use the engine, configuration and working directory selected by the workflow.');
  }
  return {operation:'custom', args:argv};
}

function customArgv(args) {
  const native = ['hcl','render','find','list','info'].includes(args[0]) || (args[0] === 'dag' && args[1] === 'graph');
  return native ? ['--non-interactive', ...args] :
    ['run','--non-interactive','--backend-require-bootstrap','--disable-bucket-update','--', ...args];
}
module.exports = {parseDispatch, customArgv};
