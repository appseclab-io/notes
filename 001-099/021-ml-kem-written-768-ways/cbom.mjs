// Reads a CBOM into what the lab asks of it: the algorithm entries with the files
// they point to, what each one says of the parameter set and where it says it, and
// the key and certificate entries with the entries they link to.
import { readFileSync } from 'node:fs';

import { SETS } from './facts.mjs';

const BY_OID = Object.fromEntries(Object.entries(SETS).map(([set, facts]) => [facts.oid, set.toUpperCase()]));
const LEVELS = { 'ML-KEM': ['512', '768', '1024'], 'ML-DSA': ['44', '65', '87'] };
const NAMED = /ml[-_ ]?(kem|dsa)[-_ ]?(1024|512|768|44|65|87)(?!\d)/i;
const FAMILY = /ml[-_ ]?(kem|dsa)|kyber|dilithium/i;

// The parameter set a text names: "ML-KEM-768" in "ml-kem-768", "ML-KEM-768" and "X25519MLKEM768".
export function namedSet(text) {
  const match = NAMED.exec(String(text ?? ''));
  if (!match) return null;
  const family = `ML-${match[1].toUpperCase()}`;
  return LEVELS[family].includes(match[2]) ? `${family}-${match[2]}` : null;
}
function namedFamily(text) {
  const match = FAMILY.exec(String(text ?? ''));
  if (!match) return null;
  if (/kyber/i.test(match[0])) return 'ML-KEM';
  if (/dilithium/i.test(match[0])) return 'ML-DSA';
  return `ML-${match[1].toUpperCase()}`;
}

const properties = (component, name) => (component.properties ?? []).filter((property) => property.name === name).map((property) => property.value);
const fileOf = (place) => place.replace(/^\.\//, '').replace(/:\d+:\d+$/, '');

export function readCbom(path) {
  const cbom = JSON.parse(readFileSync(path, 'utf8'));
  const assets = (cbom.components ?? []).filter((component) => component.type === 'cryptographic-asset');
  const byRef = new Map(assets.map((component) => [component['bom-ref'], component]));

  // An algorithm entry: what it says, in its name, in its object identifier and in its fields.
  const algorithms = assets.filter((component) => component.cryptoProperties?.assetType === 'algorithm').map((component) => {
    const fields = component.cryptoProperties.algorithmProperties ?? {};
    const inName = namedSet(component.name);
    const inOid = BY_OID[component.cryptoProperties.oid] ?? null;
    const familyField = fields.algorithmFamily ?? '';
    const family = (inName ?? inOid)?.replace(/-\d+$/, '') ?? namedFamily(component.name) ?? (LEVELS[familyField] ? familyField : null);
    const psi = fields.parameterSetIdentifier === undefined ? '' : String(fields.parameterSetIdentifier);
    return {
      ref: component['bom-ref'],
      name: component.name,
      oid: component.cryptoProperties.oid ?? '',
      primitive: fields.primitive ?? '',
      familyField,
      psi,
      nist: fields.nistQuantumSecurityLevel,
      family,
      // The set the entry says: in its name, or in its object identifier, or in its family and parameter set.
      set: inName ?? inOid ?? (family && LEVELS[family].includes(psi) ? `${family}-${psi}` : null),
      inName: inName !== null,
      inOid: inOid !== null,
      files: [...new Set(properties(component, 'cdx:crypto:sourceLocation').map(fileOf))],
      // The places in the field the standard has for them.
      occurrences: [...new Set((component.evidence?.occurrences ?? []).map((occurrence) => fileOf(occurrence.location ?? '')))],
      sourceTypes: [...new Set(properties(component, 'cdx:crypto:sourceType'))],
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

  // A key or a certificate entry, with what it links to.
  const material = assets.filter((component) => ['related-crypto-material', 'certificate'].includes(component.cryptoProperties?.assetType)).map((component) => {
    const own = component.cryptoProperties.relatedCryptoMaterialProperties ?? component.cryptoProperties.certificateProperties ?? {};
    const related = own.relatedCryptographicAssets ?? [];
    const algorithmRefs = [...(own.algorithmRef ? [own.algorithmRef] : []), ...related.filter((link) => link.type === 'algorithm').map((link) => link.ref)];
    return {
      ref: component['bom-ref'],
      name: component.name,
      assetType: component.cryptoProperties.assetType,
      type: own.type ?? '',
      size: own.size,
      sourceType: properties(component, 'cdx:crypto:sourceType')[0] ?? '',
      fromCode: properties(component, 'cdx:crypto:keyOrigin').length > 0,
      oidOfKey: properties(component, 'cdx:crypto:publicKeyAlgorithmOid')[0] ?? '',
      files: [...new Set([...properties(component, 'internal:SrcFile'), ...properties(component, 'cdx:crypto:sourceLocation').map(fileOf)])],
      algorithmRefs,
      publicKeyRefs: related.filter((link) => link.type === 'publicKey').map((link) => link.ref),
    };
  });
  const materialByRef = new Map(material.map((entry) => [entry.ref, entry]));
  const materialOfFile = new Map();
  for (const entry of material) {
    for (const file of entry.files) {
      if (!materialOfFile.has(file)) materialOfFile.set(file, []);
      materialOfFile.get(file).push(entry);
    }
  }

  return { assets, byRef, algorithms, algorithmByRef, algorithmsOfFile, material, materialByRef, materialOfFile };
}

// The key of a file entry: the entry itself for a key in a file of its own, the
// key a certificate links to for a certificate. With it, the set the scanner says
// the key is of (in a name the scanner wrote, never in the name of our file, or in
// the object identifier it read from the key), and the algorithm entry the key links to.
export function keyOfFileEntry(scan, entry) {
  const key = entry.assetType === 'certificate' ? scan.materialByRef.get(entry.publicKeyRefs[0]) ?? null : entry;
  if (!key) return { key: null, set: null, algorithm: null, link: 'none' };
  const decoded = key !== entry || key.sourceType === 'certificate';
  const algorithmRef = key.algorithmRefs[0];
  const algorithm = algorithmRef ? scan.algorithmByRef.get(algorithmRef) ?? null : null;
  const set = (decoded ? namedSet(key.name) : null) ?? BY_OID[key.oidOfKey] ?? algorithm?.set ?? null;
  return { key, set, algorithm, link: algorithmRef ? (algorithm ? 'resolves' : 'dangling') : 'none' };
}
