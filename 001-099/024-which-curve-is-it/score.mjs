// Scores CBOMs against manifest.json. For each case it gathers the algorithm entries
// the CBOM ties to the case's file: those whose cdx:crypto:sourceLocation is in the
// file, and those a key entry of the file links to (relatedCryptographicAssets). Each
// entry gets a curve from its ellipticCurve field (any alias of the CycloneDX registry)
// or, when the field is empty, from its name. Then the case gets one verdict:
//   right    an entry names the curve the run used
//   wrong    entries name curves, none of them the one the run used
//   unnamed  an elliptic-curve entry (ECDSA, ECDH, ecPublicKey...) with no curve
//   none     no elliptic-curve entry at all
// A negative is clean when the CBOM ties no elliptic-curve entry to it.
//
//   node score.mjs cboms/cases-13.9.0.json [more CBOMs...]    writes verdicts.csv, prints the tables
import { readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const { cases } = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));

import { curveOfEntry, isEcName as isEc } from './curves.mjs';

const location = (c) => (c.properties ?? []).filter((p) => p.name === 'cdx:crypto:sourceLocation').map((p) => p.value.replace(/:\d+:\d+$/, ''));

export function score(cbomFile) {
  const cbom = JSON.parse(readFileSync(cbomFile, 'utf8'));
  const all = (cbom.components ?? []).filter((c) => c.type === 'cryptographic-asset');
  const byRef = new Map(all.map((c) => [c['bom-ref'], c]));
  const algorithmsAt = new Map();
  const dangling = new Map();
  const add = (map, file, value) => map.set(file, [...(map.get(file) ?? []), value]);
  for (const c of all) {
    for (const file of location(c)) {
      if (c.cryptoProperties?.assetType === 'algorithm') add(algorithmsAt, file, c);
      for (const r of c.cryptoProperties?.relatedCryptoMaterialProperties?.relatedCryptographicAssets ?? []) {
        if (r.type !== 'algorithm') continue;
        if (byRef.has(r.ref)) add(algorithmsAt, file, byRef.get(r.ref));
        else add(dangling, file, r.ref);
      }
    }
  }
  const rows = [];
  for (const k of cases) {
    const file = k.file;
    const entries = [...new Set(algorithmsAt.get(file) ?? [])];
    const named = new Set();
    let ec = false;
    for (const e of entries) {
      const curve = curveOfEntry(e);
      if (curve) named.add(curve);
      else if (isEc(e.name)) ec = true;
    }
    let verdict;
    if (k.expect.negative) verdict = named.size || ec ? 'false-positive' : 'clean';
    else if (named.has(k.expect.curve)) verdict = 'right';
    else if (named.size) verdict = 'wrong';
    else if (ec) verdict = 'unnamed';
    else verdict = 'none';
    const fieldCurve = entries.some((e) => e.cryptoProperties?.algorithmProperties?.ellipticCurve);
    rows.push({ file, group: k.group, use: k.use, way: k.way, curve: k.expect.curve ?? '', small: k.expect.small ?? '', verdict, named: [...named].sort().join(' '), inField: fieldCurve, dangling: (dangling.get(file) ?? []).length });
  }
  return rows;
}

function table(rows, key, title) {
  const order = ['right', 'wrong', 'unnamed', 'none'];
  const groups = {};
  for (const r of rows) {
    if (r.group === 'negative') continue;
    const g = (groups[r[key]] ??= { right: 0, wrong: 0, unnamed: 0, none: 0, total: 0 });
    g[r.verdict] += 1;
    g.total += 1;
  }
  console.log(`  ${title}\n  ${''.padEnd(26)}${order.map((o) => o.padStart(9)).join('')}    total`);
  for (const [k, g] of Object.entries(groups)) console.log(`  ${String(k).padEnd(26)}${order.map((o) => String(g[o]).padStart(9)).join('')}${String(g.total).padStart(9)}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const csv = ['cbom,file,group,use,way,curve,small,verdict,named,in_field,dangling'];
  for (const f of process.argv.slice(2)) {
    const rows = score(f);
    const label = f.replace(/^.*\//, '').replace(/\.json$/, '');
    for (const r of rows) csv.push([label, r.file, r.group, r.use, r.way, r.curve, r.small, r.verdict, r.named, r.inField, r.dangling].join(','));
    const count = (pred) => rows.filter(pred).length;
    console.log(`\n${label}`);
    table(rows, 'small', '256-bit curve (P-256, secp256k1, X25519, Ed25519)?');
    console.log();
    table(rows, 'curve', 'by curve');
    console.log();
    table(rows.filter((r) => r.group === 'grid'), 'way', 'grid, by way');
    console.log();
    table(rows, 'use', 'by use');
    console.log(`  negatives: ${count((r) => r.verdict === 'clean')} clean of ${count((r) => r.group === 'negative')}`);
    console.log(`  key entries linking to an algorithm not in the CBOM: ${rows.reduce((s, r) => s + r.dangling, 0)} links, in ${count((r) => r.dangling)} cases`);
  }
  writeFileSync(join(HERE, 'verdicts.csv'), `${csv.join('\n')}\n`);
}
