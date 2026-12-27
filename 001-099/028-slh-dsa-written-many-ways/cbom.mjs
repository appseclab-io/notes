// Reads a CBOM into what the lab asks of it. For each algorithm entry: the files it
// points to, and what it says of the SLH-DSA set — in its name, in its object
// identifier, or in its fields (algorithmFamily, parameterSetIdentifier,
// nistQuantumSecurityLevel) — part by part: hash (SHA2 or SHAKE), level (128, 192,
// 256), profile (s or f), and whether it is the pre-hash HashSLH-DSA. A name the
// scanner took from our file name never counts.
import { readFileSync } from 'node:fs';

import { BY_OID, SETS } from './facts.mjs';

const FULL = /slh[-_ ]?dsa[-_ ]?(sha2|shake)[-_ ]?(128|192|256)([sf])(?![a-z0-9])/i;
const SPHINCS = /sphincs/i;
const FAMILY = /slh[-_ ]?dsa|sphincs/i;
const PSI = /^(?:(sha2|shake)[-_ ]?)?(128|192|256)([sf])?$/i;
const PREHASH = /^hash[-_ ]?slh|with[-_ ]?(sha|shake)|prehash/i;

// The parts a text gives: { hash, level, profile } or null.
export function partsOf(text) {
  const match = FULL.exec(String(text ?? ''));
  return match ? { hash: match[1].toUpperCase(), level: match[2], profile: match[3].toLowerCase() } : null;
}
const fromSet = (set) => ({ hash: SETS[set].hash, level: SETS[set].level, profile: SETS[set].profile });
const PARTS_ANY = (parts) => ['hash', 'level', 'profile'].some((part) => parts?.[part]);
export const setOfParts = (parts) => (parts?.hash && parts.level && parts.profile ? `slh-dsa-${parts.hash.toLowerCase()}-${parts.level}${parts.profile}` : null);

const properties = (component, name) => (component.properties ?? []).filter((property) => property.name === name).map((property) => property.value);
const fileOf = (place) => String(place).replace(/^\/app\//, '').replace(/^\/scan\//, '').replace(/^\.\//, '').replace(/:\d+(:\d+)?$/, '');

export function readCbom(path) {
  const cbom = JSON.parse(readFileSync(path, 'utf8'));
  const assets = (cbom.components ?? []).filter((component) => component.type === 'cryptographic-asset');
  const byRef = new Map(assets.map((component) => [component['bom-ref'], component]));

  const algorithms = assets.filter((component) => component.cryptoProperties?.assetType === 'algorithm').map((component) => {
    const fields = component.cryptoProperties.algorithmProperties ?? {};
    const oid = component.cryptoProperties.oid ?? '';
    const inName = partsOf(component.name);
    const inOid = BY_OID[oid] ? fromSet(BY_OID[oid]) : BY_OID[component.name] ? fromSet(BY_OID[component.name]) : null;
    const psiMatch = PSI.exec(String(fields.parameterSetIdentifier ?? ''));
    const inFields = psiMatch ? { hash: psiMatch[1]?.toUpperCase() ?? null, level: psiMatch[2], profile: psiMatch[3]?.toLowerCase() ?? null } : null;
    const family = Boolean(inName || inOid || FAMILY.test(component.name) || FAMILY.test(fields.algorithmFamily ?? ''));
    // The parts the entry says, from the first place that says each one.
    const parts = {};
    for (const source of [inName, inOid, inFields]) for (const key of ['hash', 'level', 'profile']) parts[key] ??= source?.[key] ?? null;
    const prehashOid = Object.values(SETS).some((facts) => facts.prehashOid === oid || facts.prehashOid === component.name);
    return {
      ref: component['bom-ref'],
      name: component.name,
      oid,
      family,
      sphincs: SPHINCS.test(component.name),
      parts,
      set: setOfParts(parts),
      where: { name: Boolean(inName), oid: Boolean(inOid), psi: fields.parameterSetIdentifier ?? null, nist: fields.nistQuantumSecurityLevel ?? null, familyField: fields.algorithmFamily ?? null },
      prehash: PREHASH.test(component.name) || prehashOid,
      files: [...new Set([...properties(component, 'cdx:crypto:sourceLocation'), ...(component.evidence?.occurrences ?? []).map((occurrence) => occurrence.location)].map(fileOf))],
    };
  });
  const algorithmByRef = new Map(algorithms.map((entry) => [entry.ref, entry]));
  const algorithmsOfFile = new Map();
  for (const entry of algorithms) {
    for (const file of entry.files) {
      if (!algorithmsOfFile.has(file)) algorithmsOfFile.set(file, []);
      algorithmsOfFile.get(file).push(entry);
    }
  }

  // Keys and certificates, with the files they come from and what they link to.
  const material = assets.filter((component) => ['related-crypto-material', 'certificate'].includes(component.cryptoProperties?.assetType)).map((component) => {
    const own = component.cryptoProperties.relatedCryptoMaterialProperties ?? component.cryptoProperties.certificateProperties ?? {};
    const related = own.relatedCryptographicAssets ?? [];
    return {
      ref: component['bom-ref'],
      name: component.name,
      assetType: component.cryptoProperties.assetType,
      algorithmRef: own.algorithmRef ?? related.find((link) => link.type === 'algorithm')?.ref ?? own.signatureAlgorithmRef ?? null,
      publicKeyRef: own.subjectPublicKeyRef ?? related.find((link) => link.type === 'publicKey')?.ref ?? null,
      keyOid: properties(component, 'cdx:crypto:publicKeyAlgorithmOid')[0] ?? '',
      files: [...new Set([...properties(component, 'internal:SrcFile'), ...properties(component, 'cdx:crypto:sourceLocation'), ...(component.evidence?.occurrences ?? []).map((occurrence) => occurrence.location)].map(fileOf).map((file) => file.split('/').pop()))],
    };
  });
  const materialByRef = new Map(material.map((entry) => [entry.ref, entry]));
  return { assets, byRef, algorithms, algorithmByRef, algorithmsOfFile, material, materialByRef };
}

// What a CBOM says of the key in a file of files/ (`name` is the file's base name):
// the key entry of the file (a certificate's subject key), the algorithm entry it
// links to, and the set they say. A key entry's own name counts only when the
// scanner wrote it (not our file name).
export function keyOfFile(scan, name) {
  const own = scan.material.filter((entry) => entry.files.includes(name));
  const certificate = own.find((entry) => entry.assetType === 'certificate');
  const key = certificate ? scan.materialByRef.get(certificate.publicKeyRef) ?? null : own.find((entry) => entry.assetType === 'related-crypto-material') ?? null;
  if (!key) return { key: null, algorithm: null, set: null, parts: {}, prehash: false, linked: certificate ? 'certificate, no key' : 'no entry' };
  const algorithm = key.algorithmRef ? scan.algorithmByRef.get(key.algorithmRef) ?? null : null;
  const nameParts = key.name === name ? null : partsOf(key.name);
  const oidSet = BY_OID[key.keyOid] ?? BY_OID[String(key.name).split('@')[0]] ?? BY_OID[String(key.ref ?? '').split('/').pop().split('@')[0]] ?? null;
  const parts = { ...(algorithm?.parts ?? {}) };
  for (const source of [nameParts, oidSet ? fromSet(oidSet) : null]) for (const part of ['hash', 'level', 'profile']) parts[part] ??= source?.[part] ?? null;
  const prehashOids = new Set(Object.values(SETS).map((facts) => facts.prehashOid));
  const prehash = Boolean(algorithm?.prehash) || prehashOids.has(key.keyOid) || [...prehashOids].some((oid) => String(key.ref ?? '').includes(oid) || String(key.name).includes(oid));
  // Does anything the scanner wrote say SLH-DSA? Not a key named after our file, or a generic name, with no algorithm.
  const slh = Boolean(algorithm?.family || algorithm?.set || setOfParts(parts) || PARTS_ANY(parts) || prehash || /slh|sphincs/i.test(nameParts ? key.name : ''));
  return { key, algorithm, slh, set: setOfParts(parts), parts, prehash, nist: algorithm?.where.nist ?? null, psi: algorithm?.where.psi ?? null, linked: algorithm ? 'key and algorithm' : key.algorithmRef ? 'dangling algorithm link' : 'key, no algorithm link' };
}
