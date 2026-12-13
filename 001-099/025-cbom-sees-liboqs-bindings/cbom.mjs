// Reads a CBOM into what the lab asks of it. For each cryptographic asset: its kind
// (algorithm or material), the files it points to, and what it says of ML-KEM or
// ML-DSA: the set (in its name, in its object identifier, or in
// parameterSetIdentifier with the family), the family alone, or an older name
// (Kyber, Dilithium). Our files have neutral names (r001.rs, p001.py), so a set in an
// entry never comes from a file name. Also the components of the SBOM part, with the
// properties that say how a native library is linked.
import { readFileSync } from 'node:fs';

import { BY_OID, SETS } from './facts.mjs';

const LEVELS = { 'ML-KEM': ['512', '768', '1024'], 'ML-DSA': ['44', '65', '87'] };
const NAME = /(ml[-_ ]?kem|ml[-_ ]?dsa)[-_ ]?(1024|512|768|44|65|87)(?![0-9])/i;
const FAMILY = /ml[-_ ]?kem|ml[-_ ]?dsa/i;
const OLD = /kyber|dilithium/i;
const familyOf = (text) => {
  const match = FAMILY.exec(String(text ?? ''));
  return match ? (/kem/i.test(match[0]) ? 'ML-KEM' : 'ML-DSA') : null;
};
const properties = (component, test) => (component.properties ?? []).filter((property) => test(property.name)).map((property) => property.value);

// The set a name says, or null: ML-KEM-768, ML_DSA_65, mldsa65...
export function setOfName(text) {
  const match = NAME.exec(String(text ?? ''));
  if (!match) return null;
  const family = familyOf(match[1]);
  return LEVELS[family].includes(match[2]) ? `${family}-${match[2]}` : null;
}

// A location as the lab names files: no /app/ or /scan/, no cases/ (Sonar scans a
// folder that holds cases/python), no line (`:12`, `#12`), then the first of
// `prefixes` + location that is a known file (rusi gives paths relative to the
// crate, src/bin/r001.rs, for the file rust/src/bin/r001.rs).
export function placeOf(location, known, prefixes = ['']) {
  const bare = String(location).replace(/^\/(app|scan)\//, '').replace(/^\.\//, '').replace(/^cases\//, '').replace(/(#\d+|:\d+(:\d+)?)$/, '');
  return prefixes.map((prefix) => prefix + bare).find((path) => known.has(path)) ?? bare;
}

export function readCbom(path, known = new Set(), prefixes = ['']) {
  const text = readFileSync(path, 'utf8').trim();
  const cbom = text ? JSON.parse(text) : {};
  const components = cbom.components ?? [];
  const cryptoComponents = components.filter((component) => component.type === 'cryptographic-asset');
  const assets = cryptoComponents.map((component) => {
    const crypto = component.cryptoProperties ?? {};
    const fields = crypto.algorithmProperties ?? {};
    const oid = crypto.oid ?? '';
    const family = familyOf(component.name) ?? familyOf(fields.algorithmFamily) ?? (BY_OID[oid] ? SETS[BY_OID[oid]].family : null);
    const psi = String(fields.parameterSetIdentifier ?? '');
    const fromFields = family && LEVELS[family]?.includes(psi) ? `${family}-${psi}` : null;
    const locations = [...properties(component, (name) => /(^|:)sourceLocation$/.test(name)), ...(component.evidence?.occurrences ?? []).map((occurrence) => occurrence.location)];
    return {
      name: component.name,
      kind: crypto.assetType ?? 'unknown',
      oid,
      family,
      old: OLD.test(component.name),
      sets: [...new Set([setOfName(component.name), BY_OID[oid] ?? null, fromFields].filter(Boolean))],
      files: [...new Set(locations.map((location) => placeOf(location, known, prefixes)))].sort(),
    };
  });
  const assetsOfFile = new Map();
  for (const asset of assets) {
    for (const file of asset.files) {
      if (!assetsOfFile.has(file)) assetsOfFile.set(file, []);
      assetsOfFile.get(file).push(asset);
    }
  }
  const libraries = components.filter((component) => component.type !== 'cryptographic-asset').map((component) => ({
    name: component.name,
    version: component.version ?? '',
    purl: component.purl ?? '',
    scope: component.scope ?? '',
    external: component.isExternal === true,
    linkage: properties(component, (name) => name === 'cdx:cargo:linkage').join(','),
    linkageEvidence: properties(component, (name) => name === 'cdx:cargo:linkageEvidence').join(','),
    providedBy: properties(component, (name) => name === 'cdx:cargo:providedBy').join(','),
  }));
  // This reader looks only at cryptographic assets in components[], and maps each
  // location to a file of the lab. Anything else fails loudly instead of reading as
  // "none": an asset anywhere else in the document, an asset with no location the
  // reader reads, or an asset that names a case file (r001.rs, p001.py) anywhere in it,
  // in whatever form, that the reader did not map to a case file.
  const read = new Set(cryptoComponents);
  (function walk(node) {
    if (Array.isArray(node)) return node.forEach(walk);
    if (!node || typeof node !== 'object') return;
    if ((node.type === 'cryptographic-asset' || node.cryptoProperties) && !read.has(node)) throw new Error(`${path}: a cryptographic asset outside components[]: ${node.name}`);
    Object.values(node).forEach(walk);
  })(cbom);
  const strings = (node, found = []) => {
    if (typeof node === 'string') found.push(node);
    else if (node && typeof node === 'object') Object.values(node).forEach((value) => strings(value, found));
    return found;
  };
  cryptoComponents.forEach((component, index) => {
    const asset = assets[index];
    if (!asset.files.length) throw new Error(`${path}: ${asset.name} has no location this reader reads`);
    const mapped = new Set(asset.files.filter((file) => known.has(file)).map((file) => file.split('/').pop()));
    for (const text of strings(component)) {
      for (const [name] of text.matchAll(/(?<![A-Za-z0-9])[rp]\d{3}\.(rs|py)(?![A-Za-z0-9])/gi)) {
        if (!mapped.has(name)) throw new Error(`${path}: ${asset.name} names ${name} in "${text}", which the reader did not map to a case file`);
      }
    }
  });
  return { assets, assetsOfFile, libraries };
}
