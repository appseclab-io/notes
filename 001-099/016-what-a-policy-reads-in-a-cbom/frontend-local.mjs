// Runs the local compliance check of the CBOMkit frontend on every CBOM of a folder.
// The check is the project's own file, frontend/src/helpers/compliance-local.js, read
// from a checkout and not changed. Here it runs under Node.js, not in a browser.
//
// usage: node frontend-local.mjs <compliance-local.mjs> <folder with CBOMs> <folder for the answers>
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [modulePath, inputs, answers] = process.argv.slice(2);
const { createLocalComplianceReport } = await import(pathToFileURL(modulePath).href);

let count = 0;
for (const relative of readdirSync(inputs, { recursive: true }).sort()) {
  if (!relative.endsWith('.json')) continue;
  const cbom = JSON.parse(readFileSync(join(inputs, relative), 'utf8'));
  const report = createLocalComplianceReport(cbom);
  const target = join(answers, relative);
  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, JSON.stringify(report) + '\n');
  count += 1;
}
console.log(`${count} files checked`);
