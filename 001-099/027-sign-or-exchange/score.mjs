// Scores the CBOMs against manifest.json: for every (curve, role) a case or file really used,
// does the CBOM say that this curve is used for that role?
//
// What carries a role, read from each entry:
//   field   (SSH protocol entries: kexAlgorithms -> kex, hostKeyAlgorithms -> auth)
//           algorithm primitive (signature -> auth, key-agree -> kex), cryptoFunctions (sign,
//           verify -> auth; keyderive -> kex), a TLS protocol entry's configured groups (kex),
//           a certificate's keyUsage (digitalSignature, keyCertSign -> auth; keyAgreement -> kex)
//   name    the algorithm or key name: ECDSA, Ed25519, EdDSA, ES256 -> auth; ECDH, X25519 -> kex
// What carries a curve: curves.mjs (ellipticCurve field, else the name), the groups of a TLS
// entry, and for a certificate the key it links to.
//
// Verdict of one (curve, role) the run used:
//   right    one entry names the curve and a field of it says the role (and not a role the run did not use)
//   both     the entry that names the curve says, by field, this role and the other one, which the run did not use
//   linked   the curve is in one entry, the role in another entry with no curve, and a key entry
//            links both (relatedCryptographicAssets): a reader can join them through the key
//   split    the curve is in one entry, the role in another entry that names no curve, and nothing links them
//   name     an entry names the curve; only its name says the role (no field)
//   wrong    entries name the curve; their fields (or, with no field, names) say only the other role
//   no-role  entries name the curve; nothing says a role
//   no-curve no entry names the curve; an entry with no curve says the role
//   none     nothing
// The column "over" of verdicts.csv counts entries that name the curve and claim, by field, a role the run did not use with it.
//
//   node score.mjs     reads cboms/one/ (one CBOM per case) and cboms/files-*.json; writes verdicts.csv
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { curveOfEntry, curveOfName } from './curves.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const SCANNERS = ['13.9.0', 'cdb9f7ae7', '13.12.0', 'theia', 'cbomkit3'];
const FILES_ONLY = new Set(['theia', 'cbomkit3']); // CBOMkit-theia and CBOMkit 3 wrote no entry for our .js files: only cases with files beside them
const GROUP = { x25519: 'X25519', secp256r1: 'P-256', prime256v1: 'P-256', secp384r1: 'P-384', 'p-256': 'P-256', 'p-384': 'P-384' };
const OTHER = { auth: 'kex', kex: 'auth' };
const SSH_KEX = { 'curve25519-sha256': 'X25519', 'curve25519-sha256@libssh.org': 'X25519', 'ecdh-sha2-nistp256': 'P-256', 'ecdh-sha2-nistp384': 'P-384' };
const SSH_HOST = { 'ssh-ed25519': 'Ed25519', 'ecdsa-sha2-nistp256': 'P-256', 'ecdsa-sha2-nistp384': 'P-384' };

const nameRole = (n = '') => {
  const s = n.toLowerCase();
  if (/ecdh|x25519|x448|curve25519|1\.3\.101\.11[01]/.test(s)) return 'kex';
  if (/ecdsa|ed25519|ed448|eddsa|^es256|1\.3\.101\.11[23]/.test(s)) return 'auth';
  return null;
};
function fieldRoles(e) {
  const out = new Set();
  const a = e.cryptoProperties?.algorithmProperties ?? {};
  if (a.primitive === 'signature') out.add('auth');
  if (a.primitive === 'key-agree') out.add('kex');
  for (const f of a.cryptoFunctions ?? []) {
    if (f === 'sign' || f === 'verify') out.add('auth');
    if (f === 'keyderive') out.add('kex');
  }
  return out;
}
// A hash entry that a scanner marks "signature" (13.9.0 writes sha-256 so) says nothing of a curve's role.
const isHash = (n = '') => /^(sha|md5|sha3)[-_]?\d*$/i.test(n);
const prop = (e, name) => (e.properties ?? []).find((p) => p.name === name)?.value;

// Every entry of a CBOM as { curve, field: Set, name: role|null }.
// The operations an algorithm entry records on its own occurrences at one place (cdxgen 13.12.0
// writes cryptoFunction=keygen or keyderive, and for WebCrypto primitive=signature, into additionalContext,
// as asked in cdxgen issue 5033).
// null when the scanner records none there: then the entry's merged fields stand.
function occurrenceRoles(e, at) {
  const occ = (e.evidence?.occurrences ?? []).filter((o) => at(o.location ?? ''));
  const ctx = occ.map((o) => String(o.additionalContext ?? ''));
  const fns = ctx.flatMap((c) => [...c.matchAll(/cryptoFunction=([\w-]+)/g)].map((m) => m[1]));
  const prims = ctx.flatMap((c) => [...c.matchAll(/primitive=([\w-]+)/g)].map((m) => m[1]));
  if (!fns.length && !prims.length) return null;
  const out = new Set();
  for (const f of fns) {
    if (f === 'sign' || f === 'verify') out.add('auth');
    if (f === 'keyderive') out.add('kex');
  }
  for (const p of prims) {
    if (p === 'signature') out.add('auth');
    if (p === 'key-agree') out.add('kex');
  }
  return out;
}

function facts(cbom, keep = () => true, at = null) {
  const all = (cbom.components ?? []).filter((c) => c.type === 'cryptographic-asset');
  const byRef = new Map(all.map((c) => [c['bom-ref'], c]));
  const out = [];
  for (const e of all.filter(keep)) {
    const t = e.cryptoProperties?.assetType;
    if (t === 'algorithm') {
      const own = at ? occurrenceRoles(e, at) : null;
      out.push({ curve: curveOfEntry(e), field: own ?? fieldRoles(e), name: nameRole(e.name), what: e.name });
    }
    else if (t === 'related-crypto-material') {
      out.push({ curve: curveOfName(e.name), field: new Set(), name: nameRole(e.name), what: e.name });
      // A key entry that links an algorithm with the curve and an algorithm with the role (no curve)
      // joins them: cdxgen links private-key@sign.js to both EC-P256 and ECDSA-SHA256.
      const linked = (e.cryptoProperties?.relatedCryptoMaterialProperties?.relatedCryptographicAssets ?? []).map((r) => byRef.get(r.ref)).filter((a) => a?.cryptoProperties?.assetType === 'algorithm');
      const curves = new Set(linked.map((a) => curveOfEntry(a)).filter(Boolean));
      const roles = new Set(linked.filter((a) => !curveOfEntry(a) && !isHash(a.name)).flatMap((a) => [...fieldRoles(a)]));
      for (const c of curves) if (roles.size) out.push({ curve: c, field: roles, name: null, what: `link ${e.name}`, link: true });
    }
    else if (t === 'protocol') {
      for (const g of (prop(e, 'cdx:crypto:tls:configuredGroups') ?? '').split(/[,:\s]+/).filter(Boolean)) out.push({ curve: GROUP[g.toLowerCase()] ?? null, field: new Set(['kex']), name: null, what: `tls ${g}` });
      // An SSH protocol entry (cdxgen 13.12.0 reads sshd_config): its key exchange and host key algorithms.
      for (const a of (prop(e, 'cdx:crypto:ssh:kexAlgorithms') ?? '').split(/[,\s]+/).filter(Boolean)) out.push({ curve: SSH_KEX[a] ?? null, field: new Set(['kex']), name: null, what: `ssh kex ${a}` });
      for (const a of (prop(e, 'cdx:crypto:ssh:hostKeyAlgorithms') ?? '').split(/[,\s]+/).filter(Boolean)) out.push({ curve: SSH_HOST[a] ?? null, field: new Set(['auth']), name: null, what: `ssh host key ${a}` });
    } else if (t === 'certificate') {
      const cp = e.cryptoProperties.certificateProperties ?? {};
      const usage = (cp.certificateExtensions ?? []).filter((x) => (x.commonExtensionName ?? x.customExtensionName) === 'keyUsage').map((x) => x.commonExtensionValue ?? x.customExtensionValue).join(',');
      const field = new Set();
      if (/digitalSignature|keyCertSign|cRLSign|nonRepudiation/.test(usage)) field.add('auth');
      if (/keyAgreement/.test(usage)) field.add('kex');
      const refs = [...(cp.relatedCryptographicAssets ?? []).filter((r) => r.type === 'publicKey' || r.type === 'publicKeyAlgorithm').map((r) => r.ref), cp.subjectPublicKeyRef].filter(Boolean);
      let curve = null;
      for (const ref of refs) {
        const k = byRef.get(ref);
        if (!k) continue;
        curve ??= curveOfEntry(k) ?? curveOfName(k.name);
        for (const r of k.cryptoProperties?.relatedCryptoMaterialProperties?.relatedCryptographicAssets ?? []) curve ??= byRef.has(r.ref) ? curveOfEntry(byRef.get(r.ref)) : null;
        const algRef = k.cryptoProperties?.relatedCryptoMaterialProperties?.algorithmRef;
        if (algRef && byRef.has(algRef)) curve ??= curveOfEntry(byRef.get(algRef));
      }
      out.push({ curve, field, name: null, what: `certificate ${usage || 'no keyUsage'}` });
    }
  }
  return out;
}

function verdict(entries, curve, role, usedRoles) {
  const withCurve = entries.filter((e) => e.curve === curve);
  const other = usedRoles.has(OTHER[role]) ? null : OTHER[role]; // the other role, when the run did not use it with this curve
  const over = withCurve.filter((e) => other && e.field.has(other)).length;
  let v;
  const direct = withCurve.filter((e) => !e.link);
  if (direct.some((e) => e.field.has(role) && !(other && e.field.has(other)))) v = 'right';
  else if (direct.some((e) => e.field.has(role))) v = 'both';
  else if (withCurve.some((e) => e.link && e.field.has(role))) v = 'linked';
  else if (other && withCurve.some((e) => e.field.has(other))) v = 'wrong';
  else if (withCurve.length && entries.some((e) => !e.curve && !isHash(e.what) && e.field.has(role))) v = 'split';
  else if (withCurve.some((e) => e.name === role)) v = 'name';
  else if (other && withCurve.some((e) => e.name === other)) v = 'wrong';
  else if (withCurve.length) v = 'no-role';
  else if (entries.some((e) => !e.curve && !isHash(e.what) && (e.field.has(role) || e.name === role))) v = 'no-curve';
  else v = 'none';
  return { v, over };
}

const rows = [];
const read = (f) => (existsSync(f) ? JSON.parse(readFileSync(f, 'utf8')) : { components: [] });
// Code: one CBOM per case.
for (const c of manifest.cases) {
  const id = c.file.split('/')[0];
  for (const s of SCANNERS) {
    if (FILES_ONLY.has(s) && !c.needs.length) continue;
    const entries = facts(read(join(HERE, 'cboms', 'one', `${id}-${s}.json`)));
    if (!c.roles.length) {
      rows.push({ scanner: s, item: id, api: c.api, group: c.group, curve: '', role: '', from: '', v: entries.some((e) => e.curve || e.field.size || e.name) ? 'false-positive' : 'clean', over: 0 });
      continue;
    }
    for (const r of c.roles) {
      const used = new Set(c.roles.filter((x) => x.curve === r.curve).map((x) => x.role));
      if (r.role === 'none') {
        const said = [...new Set(entries.filter((e) => e.curve === r.curve).flatMap((e) => [...e.field, ...(e.name ? [`name:${e.name}`] : [])]))].sort().join('+') || (entries.some((e) => e.curve === r.curve) ? 'no-role' : 'none');
        rows.push({ scanner: s, item: id, api: c.api, group: c.group, curve: r.curve, role: 'none', from: r.from, v: `says ${said}`, over: 0 });
        continue;
      }
      const { v, over } = verdict(entries, r.curve, r.role, used);
      rows.push({ scanner: s, item: id, api: c.api, group: c.group, curve: r.curve, role: r.role, from: r.from, v, over });
    }
  }
}
// Code again, as a user gets it: one CBOM of the whole of cases/, entries tied to a case by location.
const loc = (e) => [...(e.evidence?.occurrences ?? []).map((o) => o.location), ...(e.properties ?? []).filter((p) => p.name === 'cdx:crypto:sourceLocation').map((p) => p.value)].map((l) => l.replace(/^\/(app|scan)\//, '').replace(/^\//, '').replace(/:\d+(:\d+)?$/, ''));
for (const s of SCANNERS) {
  const cbom = read(join(HERE, 'cboms', `cases-${s}.json`));
  for (const c of manifest.cases) {
    const id = c.file.split('/')[0];
    if (FILES_ONLY.has(s) && !c.needs.length) continue;
    const entries = facts(cbom, (e) => loc(e).some((l) => l.split('/')[0] === id), (l) => l.split('/')[0] === id);
    for (const r of c.roles.filter((x) => x.role !== 'none')) {
      const used = new Set(c.roles.filter((x) => x.curve === r.curve).map((x) => x.role));
      const { v, over } = verdict(entries, r.curve, r.role, used);
      rows.push({ scanner: s, item: id, api: c.api, group: 'tree', curve: r.curve, role: r.role, from: r.from, v, over });
    }
  }
}

// Files: one CBOM of files/, entries tied to each file by location.
for (const s of SCANNERS) {
  const cbom = read(join(HERE, 'cboms', `files-${s}.json`));
  for (const [id, f] of Object.entries(manifest.files)) {
    const mine = (e) => loc(e).some((l) => l.split('.')[0] === id);
    const entries = facts(cbom, mine);
    const { v, over } = verdict(entries, f.curve, f.role, new Set([f.role]));
    rows.push({ scanner: s, item: id, api: f.what.split(',')[0].split(' (')[0], group: 'file', curve: f.curve, role: f.role, from: 'file', v, over });
  }
  const sshd = facts(cbom, (e) => loc(e).some((l) => l.includes('sshd_config')));
  for (const r of manifest.sshd) {
    const used = new Set(manifest.sshd.filter((x) => x.curve === r.curve).map((x) => x.role));
    const { v, over } = verdict(sshd, r.curve, r.role, used);
    rows.push({ scanner: s, item: 'sshd_config', api: r.line, group: 'file', curve: r.curve, role: r.role, from: 'file', v, over });
  }
}

writeFileSync(join(HERE, 'verdicts.csv'), `scanner,item,api,group,curve,role,from,verdict,over\n${rows.map((r) => [r.scanner, r.item, r.api, r.group, r.curve, r.role, r.from, r.v, r.over].join(',')).join('\n')}\n`);

const ORDER = ['right', 'both', 'linked', 'split', 'name', 'wrong', 'no-role', 'no-curve', 'none'];
function table(title, pick, keyOf) {
  console.log(`\n${title}`);
  for (const s of SCANNERS) {
    const groups = {};
    for (const r of rows.filter((x) => x.scanner === s && pick(x))) {
      const g = (groups[keyOf(r)] ??= Object.fromEntries([...ORDER, 'total'].map((o) => [o, 0])));
      g[r.v] += 1;
      g.total += 1;
    }
    if (!Object.keys(groups).length) continue;
    console.log(`  ${s}\n  ${''.padEnd(22)}${[...ORDER, 'total'].map((o) => o.padStart(9)).join('')}`);
    for (const [k, g] of Object.entries(groups).sort()) console.log(`  ${k.padEnd(22)}${[...ORDER, 'total'].map((o) => String(g[o]).padStart(9)).join('')}`);
  }
}
const real = (r) => r.role === 'auth' || r.role === 'kex';
table('Code, by curve and role (one CBOM per case)', (r) => real(r) && r.group !== 'file' && r.group !== 'tree', (r) => `${r.curve} ${r.role}`);
table('Code, by curve and role (one CBOM of the whole tree, as a user gets it)', (r) => r.group === 'tree', (r) => `${r.curve} ${r.role}`);
table('Code, by call (one CBOM per case)', (r) => real(r) && r.group !== 'file' && r.group !== 'tree', (r) => `${r.api} ${r.role}`);
table('Code, curve in the code or in a file beside it (one CBOM per case)', (r) => real(r) && r.group !== 'file' && r.group !== 'tree', (r) => `${r.from} ${r.role}`);
table('Files, by curve and role', (r) => r.group === 'file', (r) => `${r.curve} ${r.role}`);
console.log('\nFiles, one line each');
for (const s of SCANNERS) console.log(`  ${s}: ${rows.filter((r) => r.scanner === s && r.group === 'file').map((r) => `${r.item}${r.item === 'sshd_config' ? `(${r.curve}/${r.role})` : ''}=${r.v}`).join(' ')}`);
console.log('\nOne CBOM of the whole of cases/: entries that name a curve and claim, by field, both roles');
for (const s of SCANNERS) {
  const cbom = read(join(HERE, 'cboms', `cases-${s}.json`));
  const both = (cbom.components ?? []).filter((e) => e.cryptoProperties?.assetType === 'algorithm' && curveOfEntry(e)).filter((e) => { const f = fieldRoles(e); return f.has('auth') && f.has('kex'); });
  console.log(`  ${s}: ${both.map((e) => `${e.name} (${e.cryptoProperties.algorithmProperties.primitive}, ${e.cryptoProperties.algorithmProperties.cryptoFunctions.join('+')}; ${new Set((e.evidence?.occurrences ?? []).map((o) => o.location.split('/')[0])).size} files)`).join('; ') || 'none'}`);
}
console.log('\nControls: a key made and never used. What each CBOM says of its role');
for (const s of SCANNERS.filter((x) => !FILES_ONLY.has(x))) console.log(`  ${s}: ${rows.filter((r) => r.scanner === s && r.role === 'none').map((r) => `${r.curve} ${r.v}`).join('; ')}`);
console.log('\nNegatives (names in strings, no key)');
for (const s of SCANNERS.filter((x) => !FILES_ONLY.has(x))) console.log(`  ${s}: ${rows.filter((r) => r.scanner === s && r.group === 'negative').map((r) => r.v).join(' ')}`);
