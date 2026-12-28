import assert from 'node:assert/strict';
import {createRequire} from 'node:module';

const {ESLint} = createRequire(process.cwd() + '/package.json')('eslint');
const engine = new ESLint({overrideConfigFile: 'eslint.config.mjs'});
const results = await engine.lintFiles([
  'tools/**/*.mjs',
  'luci-app-capture-manager/htdocs/**/*.js'
]);
const formatter = await engine.loadFormatter('stylish');
console.log(formatter.format(results));
assert.equal(results.reduce((count, result) => count + result.errorCount, 0), 0, 'JavaScript lint failed');
console.log('PASS JavaScript lint');
