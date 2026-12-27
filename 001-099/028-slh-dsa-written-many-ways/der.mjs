// A small DER writer and reader. The lab makes its certificates in memory, signed
// with keys that are never written to disk, and reads the algorithm of a key back
// from its bytes with code of its own.
import crypto from 'node:crypto';

const lengthOf = (size) => {
  if (size < 0x80) return Buffer.from([size]);
  if (size < 0x100) return Buffer.from([0x81, size]);
  return Buffer.from([0x82, size >> 8, size & 0xff]);
};
export const tlv = (tag, ...parts) => {
  const body = Buffer.concat(parts.map((part) => Buffer.from(part)));
  return Buffer.concat([Buffer.from([tag]), lengthOf(body.length), body]);
};
export const sequence = (...parts) => tlv(0x30, ...parts);
export function oid(dotted) {
  const [first, second, ...rest] = dotted.split('.').map(Number);
  const bytes = [40 * first + second];
  for (let arc of rest) {
    const stack = [arc & 0x7f];
    while ((arc = Math.floor(arc / 128)) > 0) stack.unshift((arc & 0x7f) | 0x80);
    bytes.push(...stack);
  }
  return tlv(0x06, bytes);
}

const name = (commonName) => sequence(tlv(0x31, sequence(oid('2.5.4.3'), tlv(0x0c, commonName))));
const utcTime = (date) => tlv(0x17, `${date.toISOString().replace(/[-:T]/g, '').slice(2, 14)}Z`);
const extension = (id, critical, value) => sequence(oid(id), ...(critical ? [tlv(0x01, [0xff])] : []), tlv(0x04, value));

// The extensions the lab uses. Key usage is a string of bits: the first byte of
// the BIT STRING counts the unused bits of the last one.
export const EXTENSIONS = {
  authority: extension('2.5.29.19', true, sequence(tlv(0x01, [0xff]))),
  signsCertificates: extension('2.5.29.15', true, tlv(0x03, [2, 0x84])),
  keyEncipherment: extension('2.5.29.15', true, tlv(0x03, [5, 0x20])),
  localhost: extension('2.5.29.17', false, sequence(tlv(0x82, 'localhost'))),
};

export const pem = (label, der) => `-----BEGIN ${label}-----\n${der.toString('base64').match(/.{1,64}/g).join('\n')}\n-----END ${label}-----\n`;

// An X.509 version 3 certificate for subjectKey, signed with issuerKey.
// `signature` is the object identifier of the signature and the digest crypto.sign
// takes with it: null for SLH-DSA, which hashes the message itself. `subjectSpki`,
// when given, is the SubjectPublicKeyInfo of the subject as bytes, written as is.
export function certificate({ subject, issuer, subjectKey, subjectSpki, issuerKey, signature, extensions = [], days = 365 }) {
  const algorithm = sequence(oid(signature.oid));
  const body = sequence(
    tlv(0xa0, tlv(0x02, [2])),
    tlv(0x02, [1], crypto.randomBytes(8)),
    algorithm,
    name(issuer),
    sequence(utcTime(new Date(Date.now() - 3600e3)), utcTime(new Date(Date.now() + days * 86400e3))),
    name(subject),
    subjectSpki ?? subjectKey.export({ type: 'spki', format: 'der' }),
    ...(extensions.length > 0 ? [tlv(0xa3, sequence(...extensions))] : []),
  );
  return pem('CERTIFICATE', sequence(body, algorithm, tlv(0x03, [0], crypto.sign(signature.digest, body, issuerKey))));
}

function read(bytes, at) {
  let length = bytes[at + 1];
  let start = at + 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    length = 0;
    for (let index = 0; index < count; index += 1) length = length * 256 + bytes[start + index];
    start += count;
  }
  return { tag: bytes[at], start, end: start + length };
}

// Reads a SubjectPublicKeyInfo: the object identifier of its algorithm, dotted,
// and the size of the key in bytes.
export function readSpki(der) {
  const outer = read(der, 0);
  const algorithm = read(der, outer.start);
  const id = read(der, algorithm.start);
  const key = read(der, algorithm.end);
  if (outer.tag !== 0x30 || algorithm.tag !== 0x30 || id.tag !== 0x06 || key.tag !== 0x03) throw new Error('not a SubjectPublicKeyInfo');
  const arcs = [Math.floor(der[id.start] / 40), der[id.start] % 40];
  let arc = 0;
  for (const byte of der.subarray(id.start + 1, id.end)) {
    arc = arc * 128 + (byte & 0x7f);
    if (!(byte & 0x80)) {
      arcs.push(arc);
      arc = 0;
    }
  }
  return { oid: arcs.join('.'), keyBytes: key.end - key.start - 1 };
}

// The bytes inside a PEM block.
export const fromPem = (text) => Buffer.from(String(text).replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');

// A SubjectPublicKeyInfo with the given algorithm identifier and raw key bytes.
export const spki = (dotted, key) => sequence(sequence(oid(dotted)), tlv(0x03, [0], key));
