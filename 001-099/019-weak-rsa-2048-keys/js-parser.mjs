// Gives each certificate to the JavaScript reader that ships in cdxgen itself, the one
// a scan uses for the files its certificate plugin was not given: classifyCryptoFile,
// then certRecordFromDer. It shows whether that reader could list a certificate the
// scan leaves out.
//
// usage: node js-parser.mjs <cdxgen's lib/inventory/certificates.js> <folder of .crt files>
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

const { classifyCryptoFile, certRecordFromDer } = await import(process.argv[2]);
const folder = process.argv[3];

console.log('file\tclassified as\trecord\tkey bits');
for (const file of readdirSync(folder).filter((f) => f.endsWith('.crt')).sort()) {
  const classification = classifyCryptoFile(readFileSync(join(folder, file)));
  const record = classification.kind === 'certificates' ? certRecordFromDer(classification.ders[0]) : undefined;
  console.log(`${file}\t${classification.kind}\t${record ? 'yes' : 'NONE'}\t${record?.keyBits ?? '-'}`);
}
