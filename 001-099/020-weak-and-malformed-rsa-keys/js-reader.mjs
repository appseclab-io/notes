// Gives each of the 1,024 files to the JavaScript reader that ships in cdxgen itself (lib/inventory/certificates.js),
// the one a scan uses for the files its certificate plugin was not given and for Kubernetes secrets:
// classifyCryptoFile, then certRecordFromDer, or kubernetesTlsSecretRecords for a secret. It shows what cdxgen's
// own code makes of a file the plugin leaves out. Run inside the scanner's image.
// usage: node js-reader.mjs <cdxgen's lib/inventory/certificates.js>   (reads grid/manifest.json, prints JSON)
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const { classifyCryptoFile, certRecordFromDer, kubernetesTlsSecretRecords } = await import(process.argv[2]);
const grid = new URL('./grid/', import.meta.url).pathname;
const manifest = JSON.parse(readFileSync(join(grid, 'manifest.json'), 'utf8'));

const result = {};
for (const item of manifest.files) {
  const subject = `CN=lab 020 ${item.key} ${item.form}`;
  const data = readFileSync(join(grid, item.path));
  let records = [];
  let kind;
  if (item.container.startsWith('c8')) {
    kind = 'k8s-secret';
    records = kubernetesTlsSecretRecords(data.toString(), { file: item.path });
  } else {
    const classification = classifyCryptoFile(data);
    kind = classification.kind;
    if (kind === 'certificates') records = classification.ders.map((d) => certRecordFromDer(d)).filter(Boolean);
  }
  const ours = records.find((r) => r.subject === subject);
  result[item.path] = ours
    ? { verdict: 'listed', keyName: ours.keyName ?? null, keyBits: ours.keyBits ?? null }
    : { verdict: kind === 'certificates' || kind === 'k8s-secret' ? 'no record' : kind };
}
console.log(JSON.stringify(result));
