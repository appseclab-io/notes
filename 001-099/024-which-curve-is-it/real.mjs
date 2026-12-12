// Part 2: what a CBOM of a real project says of its elliptic curves. For each CBOM it takes
// the cryptographic entries of the elliptic-curve kind (a curve in the field or the name, or an
// ECDSA, ECDH or ecPublicKey entry with none) and counts them two ways: entries, and places in
// the code or files (cdx:crypto:sourceLocation, evidence occurrences). Each is "named" when the
// entry gives a curve, "unnamed" when it does not. Stanimir Tenev's count, which this follows,
// is of lines; a CBOM has entries, and places when the scanner records them.
//
//   node real.mjs out/openssh-portable-13.9.0.json ...
import { readFileSync } from 'node:fs';
import { curveOfEntry, isEcName } from './curves.mjs';

const SMALL = new Set(['P-256', 'secp256k1', 'X25519', 'Ed25519']);
const isEcKind = (name = '') => isEcName(name) || /^(ec|ecdsa|ecdh)[-_]/i.test(name);

for (const file of process.argv.slice(2)) {
  const cbom = JSON.parse(readFileSync(file, 'utf8'));
  const all = (cbom.components ?? []).filter((c) => c.type === 'cryptographic-asset');
  const rows = { named: { entries: 0, places: 0 }, unnamed: { entries: 0, places: 0 } };
  const curves = {};
  const where = { code: 0, files: 0 };
  for (const e of all) {
    // A name that is a file name (ec_secp384r1_key.pem) says what someone called the file, not
    // what the scanner read: the curve then comes from the field only.
    const fileName = /\.(pem|pub|key|crt|cer|der|p12|pfx|jwk|json)$|_openssh/i.test(e.name ?? '');
    const field = e.cryptoProperties?.algorithmProperties?.ellipticCurve;
    const curve = fileName ? (field ? curveOfEntry(e) : null) : curveOfEntry(e);
    if (!curve && !isEcKind(e.name) && !(fileName && /ec|ecdsa|ed25519|ed448|x25519|nistp|secp|prime256/i.test(e.name))) continue;
    const places = new Set([
      ...(e.properties ?? []).filter((p) => p.name === 'cdx:crypto:sourceLocation').map((p) => p.value),
      ...(e.evidence?.occurrences ?? []).map((o) => `${o.location}${o.line ? `:${o.line}` : ''}`),
    ]);
    const kind = curve ? 'named' : 'unnamed';
    const code = [...places].some((p) => /\.(c|h|go|py|js|mjs|ts|java|rs):\d+/.test(p));
    where[code ? 'code' : 'files'] += 1;
    rows[kind].entries += 1;
    rows[kind].places += places.size || 1;
    if (curve) curves[curve] = (curves[curve] ?? 0) + (places.size || 1);
  }
  const share = (k) => {
    const t = rows.named[k] + rows.unnamed[k];
    return t ? `${rows.unnamed[k]} of ${t} unnamed (${Math.round((100 * rows.unnamed[k]) / t)}%)` : 'none';
  };
  const small = Object.entries(curves).filter(([c]) => SMALL.has(c)).reduce((s, [, n]) => s + n, 0);
  const named = Object.values(curves).reduce((s, n) => s + n, 0);
  console.log(`${file.replace(/^.*\//, '').replace(/\.json$/, '')}: ${all.length} cryptographic entries`);
  console.log(`  elliptic-curve entries: ${share('entries')}; places: ${share('places')}; from code ${where.code}, from key and certificate files ${where.files}`);
  console.log(`  named places by curve: ${Object.entries(curves).sort().map(([c, n]) => `${c} ${n}`).join(', ') || 'none'}${named ? `; 256-bit ${small} of ${named}` : ''}`);
}
