// Scores the CBOMs of files/ (keys, public keys, certificates, JWKs). For each file
// it gathers the entries that point to it (a location, a source property or a name
// equal to the file's name), the entries those link to (relatedCryptographicAssets,
// a certificate's signatureAlgorithmRef and subjectPublicKeyRef, an algorithmRef),
// and gives the file one verdict with the same rules and curve names as score.mjs.
//
//   node score-files.mjs cboms/files-13.9.0.json cboms/files-cdb9f7a.json cboms/files-theia.json
import { readFileSync, readdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { curveOfEntry, isEcName } from './curves.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const FILE_CURVE = Object.fromEntries(Object.entries(JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8')).files).map(([curve, id]) => [id, curve]));
const files = readdirSync(join(HERE, 'files')).sort();

function pointsTo(entry, file) {
  const base = file.replace(/\.(key|pub|crt|jwk\.json)$/, '');
  const places = [
    ...(entry.evidence?.occurrences ?? []).map((o) => o.location),
    ...(entry.properties ?? []).filter((p) => /SrcFile|sourceLocation|occurrences/.test(p.name)).map((p) => p.value),
  ];
  if (places.some((p) => p === file || p?.endsWith(`/${file}`) || p?.startsWith(`${file}:`))) return true;
  if (entry.name === file) return true;
  return entry.cryptoProperties?.assetType === 'certificate' && file.endsWith('.crt') && entry.name === base;
}

function linked(entry) {
  const p = entry.cryptoProperties ?? {};
  return [
    ...(p.relatedCryptoMaterialProperties?.relatedCryptographicAssets ?? []).map((r) => r.ref),
    p.relatedCryptoMaterialProperties?.algorithmRef,
    p.certificateProperties?.signatureAlgorithmRef,
    p.certificateProperties?.subjectPublicKeyRef,
    ...(p.certificateProperties?.relatedCryptographicAssets ?? []).map((r) => r.ref),
  ].filter(Boolean);
}

export function scoreFiles(cbomFile) {
  const cbom = JSON.parse(readFileSync(cbomFile, 'utf8'));
  const all = (cbom.components ?? []).filter((c) => c.type === 'cryptographic-asset');
  const byRef = new Map(all.map((c) => [c['bom-ref'], c]));
  return files.map((file) => {
    const seen = new Set();
    const queue = all.filter((e) => pointsTo(e, file));
    while (queue.length) {
      const e = queue.shift();
      if (seen.has(e)) continue;
      seen.add(e);
      for (const ref of linked(e)) if (byRef.has(ref)) queue.push(byRef.get(ref));
    }
    const named = new Set();
    let ec = false;
    for (const e of seen) {
      const curve = curveOfEntry(e);
      if (curve) named.add(curve);
      else if (isEcName(e.name)) ec = true;
    }
    const want = FILE_CURVE[file.split('.')[0]];
    const verdict = named.has(want) ? 'right' : named.size ? 'wrong' : ec ? 'unnamed' : seen.size ? 'no-algorithm' : 'none';
    return { file, curve: want, verdict, named: [...named].join(' '), entries: seen.size };
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const f of process.argv.slice(2)) {
    const rows = scoreFiles(f);
    const label = f.replace(/^.*\//, '').replace(/\.json$/, '');
    console.log(`\n${label}`);
    const kinds = ['key', 'pub', 'crt', 'jwk.json'];
    console.log(`  ${'curve'.padEnd(11)}${kinds.map((k) => k.padStart(14)).join('')}`);
    for (const curve of Object.keys(FILE_CURVE)) {
      const cells = kinds.map((k) => rows.find((r) => r.file === `${curve}.${k}`)?.verdict ?? '-');
      console.log(`  ${FILE_CURVE[curve].padEnd(11)}${cells.map((c) => c.padStart(14)).join('')}`);
    }
    const tally = rows.reduce((t, r) => ({ ...t, [r.verdict]: (t[r.verdict] ?? 0) + 1 }), {});
    console.log(`  ${rows.length} files: ${Object.entries(tally).map(([k, v]) => `${k} ${v}`).join(', ')}`);
  }
}
