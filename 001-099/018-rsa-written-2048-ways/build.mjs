// Makes cases/built/: twelve cases, as two build tools write them. TypeScript
// compiles the three TypeScript cases of each node:crypto use, to CommonJS and to
// ES modules, and esbuild bundles the three ES module cases, plain and minified.
// The output is what the tools wrote, with one comment line on top that names the
// source.
//
// Run it from this folder, after generate.mjs, on a machine that has the two packages:
//   node build.mjs /path/to/node_modules/typescript /path/to/node_modules/esbuild
// The lab was built with TypeScript 6.0.3 and esbuild 0.28.2. The built files are
// in the repository, so running this is only needed to make them again.
import { mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const OUT = join(HERE, 'cases', 'built');
const [typescriptPath, esbuildPath] = process.argv.slice(2);
if (!typescriptPath || !esbuildPath) {
  console.log('usage: node build.mjs /path/to/node_modules/typescript /path/to/node_modules/esbuild');
  process.exit(1);
}
const require = createRequire(import.meta.url);
const ts = require(resolve(typescriptPath));
const esbuild = require(resolve(esbuildPath));
const version = (path) => JSON.parse(readFileSync(join(resolve(path), 'package.json'), 'utf8')).version;
const tools = { typescript: version(typescriptPath), esbuild: version(esbuildPath) };

// The source of a built case: the case of that use with that way to reach and the name written in the call.
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const sourceOf = (op, access) => manifest.cases.find((item) => item.op === op && item.access === access && item.value === 'literal' && ['grid', 'more'].includes(item.group));

const ROWS = [
  ['b01', `TypeScript ${tools.typescript} to CommonJS, from the namespace import`, 'tsc-namespace', 'tsc', 'ts-namespace'],
  ['b02', `TypeScript ${tools.typescript} to CommonJS, from the import by name`, 'tsc-by-name', 'tsc', 'ts-by-name'],
  ['b03', `TypeScript ${tools.typescript} to CommonJS, from the default import`, 'tsc-default', 'tsc', 'ts-default'],
  ['b04', `TypeScript ${tools.typescript} to ES modules, from the namespace import`, 'tsc-esm-namespace', 'tsc-esm', 'ts-namespace'],
  ['b05', `TypeScript ${tools.typescript} to ES modules, from the import by name`, 'tsc-esm-by-name', 'tsc-esm', 'ts-by-name'],
  ['b06', `TypeScript ${tools.typescript} to ES modules, from the default import`, 'tsc-esm-default', 'tsc-esm', 'ts-default'],
  ['b07', `esbuild ${tools.esbuild} bundle, from the ES module with a default import`, 'esbuild-default', 'bundle', 'esm-default'],
  ['b08', `esbuild ${tools.esbuild} bundle, from the ES module with an import by name`, 'esbuild-by-name', 'bundle', 'esm-by-name'],
  ['b09', `esbuild ${tools.esbuild} bundle, from the ES module with a namespace import`, 'esbuild-namespace', 'bundle', 'esm-namespace'],
  ['b10', 'The bundle of b07, minified', 'esbuild-default-minified', 'minify', 'esm-default'],
  ['b11', 'The bundle of b08, minified', 'esbuild-by-name-minified', 'minify', 'esm-by-name'],
  ['b12', 'The bundle of b09, minified', 'esbuild-namespace-minified', 'minify', 'esm-namespace'],
];

rmSync(OUT, { recursive: true, force: true });
mkdirSync(OUT, { recursive: true });
const cases = [];
for (const op of ['enc', 'sig', 'gen']) {
  for (const [row, , name, tool, access] of ROWS) {
    const source = sourceOf(op, access);
    const file = `built/${op}-${row}-${name}.${tool === 'tsc-esm' ? 'mjs' : 'js'}`;
    const banner = `// Built from ${source.file} by ${tool.startsWith('tsc') ? `TypeScript ${tools.typescript}` : `esbuild ${tools.esbuild}`}.`;
    if (tool.startsWith('tsc')) {
      const { outputText } = ts.transpileModule(readFileSync(join(HERE, 'cases', source.file), 'utf8'), {
        compilerOptions: { module: tool === 'tsc' ? ts.ModuleKind.CommonJS : ts.ModuleKind.ESNext, target: ts.ScriptTarget.ES2022, esModuleInterop: true },
        fileName: source.file,
      });
      writeFileSync(join(HERE, 'cases', file), `${banner}\n${outputText}`);
    } else {
      esbuild.buildSync({
        entryPoints: [join(HERE, 'cases', source.file)],
        outfile: join(HERE, 'cases', file),
        bundle: true,
        platform: 'node',
        format: 'cjs',
        minify: tool === 'minify',
        banner: { js: banner },
        logLevel: 'silent',
      });
    }
    cases.push({ file, group: 'built', op, row, from: source.file, expect: source.expect });
  }
}

const tables = [{
  group: 'built',
  title: 'node:crypto, as two build tools write it',
  columns: [['enc', 'encrypt'], ['sig', 'sign'], ['gen', 'key pair']],
  rows: ROWS.map(([row, how]) => [row, how]),
}];
writeFileSync(join(HERE, 'manifest-built.json'), `${JSON.stringify({ tools, tables, cases }, null, 1)}\n`);
console.log(`${cases.length} cases written to cases/built/ with TypeScript ${tools.typescript} and esbuild ${tools.esbuild}`);
