// Runs the cases of manifest.json once, for one variant, and writes one line of
// JSON per case: the exit code, what it printed on stdout and on stderr. It runs
// inside the cdxgen image (run-cases.sh starts it with the mounts and the
// environment of the variant); each case gets the environment variables its
// manifest entry names (the env-other ways).
//
//   node run-cases.mjs --variant A --lang rust --dir /bins --out /runs/A.jsonl [--only r001,r002]
import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';

const HERE = dirname(fileURLToPath(import.meta.url));
const { values } = parseArgs({ options: { variant: { type: 'string' }, lang: { type: 'string' }, dir: { type: 'string' }, out: { type: 'string' }, only: { type: 'string' }, unset: { type: 'string' } } });
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const only = values.only ? new Set(values.only.split(',')) : null;
// --unset VAR: the case runs without that variable even if its manifest entry sets it (a mutant).
const unset = values.unset ? new Set(values.unset.split(',')) : new Set();

const lines = [];
for (const entry of manifest.cases.filter((c) => c.lang === values.lang && (!only || only.has(c.id)))) {
  const env = { ...process.env };
  for (const [name, value] of Object.entries(entry.env ?? {})) if (!unset.has(name)) env[name] = value;
  const [command, args] = values.lang === 'rust' ? [join(values.dir, entry.id), []] : ['python3', [join(values.dir, `${entry.id}.py`)]];
  const result = spawnSync(command, args, { env, encoding: 'utf8', timeout: 120_000 });
  lines.push(JSON.stringify({ variant: values.variant, id: entry.id, exit: result.status ?? (result.signal ? `signal ${result.signal}` : 'none'), stdout: (result.stdout ?? '').trim(), stderr: (result.stderr ?? '').trim() }));
}
writeFileSync(values.out, lines.join('\n') + '\n');
console.log(`${values.variant}: ${lines.length} cases run`);
