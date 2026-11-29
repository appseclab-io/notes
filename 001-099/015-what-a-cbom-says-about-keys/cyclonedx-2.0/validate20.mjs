// Validates JSON files against the CycloneDX 2.0 schema of a checked-out tree,
// the same way tools/src/test/js/schema-v2/json-schema-functional-tests.js does
// (Ajv 2020, modules added by $id, formats on, strict off).
//
// usage: node validate20.mjs <ajv node_modules dir> <spec tree> [--control] [file ...]
import { createRequire } from 'node:module';
import { readFileSync, readdirSync } from 'node:fs';
import { join, basename } from 'node:path';

const [, , modulesDir, tree, ...rest] = process.argv;
const require = createRequire(join(modulesDir, 'x.js'));
const Ajv2020 = require('ajv/dist/2020.js').default ?? require('ajv/dist/2020.js');
const draft7 = require('ajv/dist/refs/json-schema-draft-07.json');
const addFormats = require('ajv-formats').default ?? require('ajv-formats');
const ajvVersion = require('ajv/package.json').version;

const read = (p) => JSON.parse(readFileSync(p, 'utf8'));
const schemaRoot = join(tree, 'schema');
const ajv = new Ajv2020({ verbose: false, allErrors: true, addUsedSchema: false, strict: false, validateFormats: true });
ajv.addMetaSchema(draft7);
ajv.addSchema(read(join(schemaRoot, 'spdx.schema.json')), 'https://cyclonedx.org/schema/spdx.schema.json');
ajv.addSchema(read(join(schemaRoot, 'cryptography-defs.schema.json')), 'https://cyclonedx.org/schema/cryptography-defs.schema.json');
ajv.addSchema(read(join(schemaRoot, 'behavior-taxonomy.schema.json')), 'https://cyclonedx.org/schema/behavior-taxonomy.schema.json');
const modules = join(schemaRoot, '2.0', 'modules');
for (const f of readdirSync(modules).filter((f) => f.endsWith('.schema.json'))) {
  ajv.addSchema(read(join(modules, f)), `https://cyclonedx.org/schema/2.0/modules/${f}`);
}
addFormats(ajv);
ajv.addFormat('idn-email', true); // the project uses ajv-formats-draft2019 for this one only
ajv.addFormat('iri', true);
ajv.addFormat('iri-reference', true);
const validate = ajv.compile(read(join(schemaRoot, '2.0', 'cyclonedx-2.0.schema.json')));
console.log(`ajv ${ajvVersion}, schema: schema/2.0/cyclonedx-2.0.schema.json + modules`);

let files = rest.filter((a) => a !== '--control');
if (rest.includes('--control')) {
  const dir = join(tree, 'tools', 'src', 'test', 'resources', '2.0');
  let ok = 0, bad = [];
  const names = readdirSync(dir).filter((f) => f.endsWith('.json'));
  for (const f of names) {
    const expectValid = f.startsWith('valid-');
    if (!expectValid && !f.startsWith('invalid-')) continue;
    const got = validate(read(join(dir, f)));
    if (got === expectValid) ok++; else bad.push(`${f}: expected ${expectValid ? 'valid' : 'invalid'}, got ${got ? 'valid' : 'invalid'}`);
  }
  console.log(`control: ${ok} of ${ok + bad.length} project examples judged as their file name says`);
  for (const b of bad) console.log('  MISMATCH', b);
}
let failed = 0;
for (const f of files) {
  const got = validate(read(f));
  if (got) console.log(`VALID    ${basename(f)}`);
  else {
    failed++;
    console.log(`INVALID  ${basename(f)}`);
    const seen = new Set();
    for (const e of validate.errors) {
      const line = `  ${e.instancePath || '/'} ${e.message}${e.params?.additionalProperty ? ` (${e.params.additionalProperty})` : ''}${e.params?.unevaluatedProperty ? ` (${e.params.unevaluatedProperty})` : ''}${e.params?.allowedValues ? ` (${e.params.allowedValues.length} allowed values)` : ''}`;
      if (!seen.has(line)) { seen.add(line); console.log(line); }
    }
  }
}
process.exitCode = failed ? 1 : 0;
