// Runs every Node.js case of manifest.json once, and checks with code of our own
// that it did what the list says: that the key it made is of the set named there,
// read three ways (what Node.js calls it; the object identifier and the size of
// the public key in its bytes; the size of a signature it makes, which must
// verify), against facts.mjs. For Java, Go and Python it reads what run-langs.sh
// saved (work/langs/*.jsonl): each program prints its public key and the size of
// its signature, and says whether the signature verified.
//
// Run it from this folder, in the Node.js of the cdxgen image (it needs 24.8.0 or
// later): node oracle.mjs [--jobs N]. It prints one line per case that fails, and a
// count per group. Keys are made in memory and never written to disk.
import { fork } from 'node:child_process';
import crypto from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { availableParallelism } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { fromPem, readSpki } from './der.mjs';
import { BY_OID, SETS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const NODE_GROUPS = new Set(['grid', 'more', 'unwritten', 'negative']);
// The name liboqs gives the digest RFC 9909 pairs with each set.
const OQS_PREHASH = { sha256: 'SHA2_256', sha512: 'SHA2_512', shake128: 'SHAKE_128', shake256: 'SHAKE_256' };
const data = Buffer.from('a release to sign');

// What the cases that sign or check with a key of the caller receive: SLH-DSA-SHA2-128s.
function inputOf() {
  const slh = crypto.generateKeyPairSync('slh-dsa-sha2-128s');
  return {
    data,
    requested: 'slh-dsa-shake-256f',
    slhPublicKey: slh.publicKey,
    slhPrivateKey: slh.privateKey,
    slhPrivatePem: slh.privateKey.export({ type: 'pkcs8', format: 'pem' }),
    slhSignature: crypto.sign(null, data, slh.privateKey),
  };
}

const problems = (list) => list.filter(Boolean);
function spkiProblems(der, set, oid = SETS[set].oid) {
  let read;
  try {
    read = readSpki(Buffer.from(der));
  } catch (error) {
    return [error.message];
  }
  return problems([read.oid !== oid && `identifier ${read.oid}, not ${oid}`, read.keyBytes !== SETS[set].publicKey && `public key of ${read.keyBytes} bytes, not ${SETS[set].publicKey}`]);
}
function signatureProblems(signature, verified, set) {
  return problems([signature !== SETS[set].signature && `signature of ${signature} bytes, not ${SETS[set].signature}`, verified !== true && 'the signature does not verify']);
}
function pairProblems(pair, set, { signature, context } = {}) {
  if (!pair?.publicKey || !pair?.privateKey) return ['no key pair'];
  const found = problems([pair.publicKey.asymmetricKeyType !== set && `Node.js calls the key ${pair.publicKey.asymmetricKeyType}`, pair.privateKey.asymmetricKeyType !== set && `Node.js calls the private key ${pair.privateKey.asymmetricKeyType}`]);
  if (found.length) return found;
  found.push(...spkiProblems(pair.publicKey.export({ type: 'spki', format: 'der' }), set));
  const own = signature ?? crypto.sign(null, data, context ? { key: pair.privateKey, context } : pair.privateKey);
  const verified = crypto.verify(null, data, context ? { key: pair.publicKey, context } : pair.publicKey, own);
  return [...found, ...signatureProblems(own.length, verified, set)];
}
// The SLH-DSA key objects anywhere in what a case returned, by the set Node.js names.
function setsIn(value, seen = new Set()) {
  if (value instanceof crypto.KeyObject) return value.asymmetricKeyType?.startsWith('slh-dsa-') ? [value.asymmetricKeyType] : [];
  if (!value || typeof value !== 'object' || seen.has(value)) return [];
  seen.add(value);
  return [...new Set(Object.values(value).flatMap((item) => setsIn(item, seen)))];
}

async function check(item, input) {
  const saved = {};
  for (const [name, value] of Object.entries(item.env ?? {})) {
    saved[name] = process.env[name];
    process.env[name] = value;
  }
  try {
    const module = await import(pathToFileURL(join(HERE, 'cases', item.file)).href);
    const result = await (module.run ?? module.default?.run)(input);
    const set = item.set;
    switch (item.op) {
      case 'pair':
        return pairProblems(result, set);
      case 'pair-sign':
      case 'pair-sign-object':
        return pairProblems(result, set, { signature: result.signature, context: result.context ? Buffer.from(result.context) : undefined });
      case 'sign-caller':
      case 'sign-pem':
        return signatureProblems(result.length, crypto.verify(null, data, input.slhPublicKey, result), set);
      case 'verify-caller':
        return result === true ? [] : ['the signature does not verify'];
      default: {
        // A negative case: the sets of the keys it returned must be the sets in `runs`, and no other.
        const found = setsIn(result).sort();
        const runs = [...item.expect.runs].sort();
        return found.join() === runs.join() ? [] : [`it makes ${found.join(', ') || 'no SLH-DSA key'}, not ${runs.join(', ') || 'none'}`];
      }
    }
  } catch (error) {
    return [`throws: ${error.message}`];
  } finally {
    for (const [name, value] of Object.entries(saved)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

// Java, Go and Python: what run-langs.sh saved.
function checkLang(item, output) {
  if (!output) return ['no output: run run-langs.sh'];
  if (output.error) return [`fails: ${output.error.split('\n')[0]}`];
  const { set, variant } = item.expect;
  const found = [];
  if (output.spki) {
    const der = Buffer.from(output.spki, 'base64');
    if (variant === 'sphincs') {
      const read = readSpki(der);
      if (BY_OID[read.oid]) found.push(`identifier ${read.oid} is one of FIPS 205`);
      if (read.keyBytes !== SETS[set].publicKey) found.push(`public key of ${read.keyBytes} bytes`);
    } else found.push(...spkiProblems(der, set, variant === 'hash-slh-dsa' ? SETS[set].prehashOid : SETS[set].oid));
  } else {
    const name = String(output.name ?? '');
    const tail = `${SETS[set].hash}_${SETS[set].level}${SETS[set].profile.toUpperCase()}`;
    const wanted = item.group === 'go' ? SETS[set].standard : variant === 'hash-slh-dsa' ? `SLH_DSA_${OQS_PREHASH[SETS[set].prehashDigest]}_PREHASH_${tail}` : `SLH_DSA_PURE_${tail}`;
    if (name !== wanted) found.push(`the library names it ${name}, not ${wanted}`);
    // Go: a pre-hash signature must not verify as pure SLH-DSA over the message, and a pure one must.
    if (item.group === 'go' && output.pureVerifies !== (variant !== 'hash-slh-dsa')) found.push(variant === 'hash-slh-dsa' ? 'the signature verifies as pure SLH-DSA: not pre-hash' : 'the signature does not verify as pure SLH-DSA');
    const length = Buffer.from(output.public, 'base64').length;
    if (length !== SETS[set].publicKey) found.push(`public key of ${length} bytes`);
  }
  return [...found, ...signatureProblems(output.signature, output.verified, set)];
}

function langOutputs() {
  const outputs = new Map();
  for (const group of ['java', 'go', 'python']) {
    const path = join(HERE, 'work', 'langs', `${group}.jsonl`);
    if (!existsSync(path)) continue;
    for (const line of readFileSync(path, 'utf8').split('\n').filter(Boolean)) {
      const { file, stdout, error } = JSON.parse(line);
      let parsed = null;
      try {
        parsed = error ? { error } : JSON.parse(stdout.trim().split('\n').pop());
      } catch {
        parsed = { error: `not JSON: ${stdout.slice(0, 80)}` };
      }
      outputs.set(file, parsed);
    }
  }
  return outputs;
}

const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const files = existsSync(join(HERE, 'manifest-files.json')) ? JSON.parse(readFileSync(join(HERE, 'manifest-files.json'), 'utf8')).files : [];

if (process.argv[2] === '--worker') {
  // A worker: checks the Node.js cases whose index is its share.
  const [share, of] = process.argv.slice(3).map(Number);
  const input = inputOf();
  const failed = [];
  const nodeCases = manifest.cases.filter((item) => NODE_GROUPS.has(item.group));
  for (let index = share; index < nodeCases.length; index += of) {
    const item = nodeCases[index];
    const found = await check(item, input);
    if (found.length) failed.push({ file: item.file, found });
  }
  process.send({ failed, count: Math.ceil((nodeCases.length - share) / of) });
} else {
  const jobs = Number(process.argv[process.argv.indexOf('--jobs') + 1]) || availableParallelism();
  const results = await Promise.all(Array.from({ length: jobs }, (_, share) => new Promise((resolve, reject) => {
    const child = fork(fileURLToPath(import.meta.url), ['--worker', String(share), String(jobs)], { execArgv: ['--disable-warning=ExperimentalWarning', '--disable-warning=MODULE_TYPELESS_PACKAGE_JSON'] });
    child.on('message', resolve);
    child.on('exit', (code) => code && reject(new Error(`worker ${share} exited ${code}`)));
  })));
  const failed = new Map(results.flatMap((result) => result.failed).map((entry) => [entry.file, entry.found]));
  const outputs = langOutputs();
  for (const item of manifest.cases.filter((one) => !NODE_GROUPS.has(one.group))) {
    const found = checkLang(item, outputs.get(item.file));
    if (found.length) failed.set(item.file, found);
  }
  // The files of files/: the key in each is read from its bytes.
  for (const item of files) {
    const text = readFileSync(join(HERE, item.file), 'utf8');
    let der = fromPem(text);
    if (item.kind === 'certificate') der = spkiOfCertificate(der);
    const found = spkiProblems(der, item.set, item.variant === 'hash-slh-dsa' ? SETS[item.set].prehashOid : SETS[item.set].oid);
    if (found.length) failed.set(item.file, found);
  }
  const counts = {};
  for (const item of [...manifest.cases, ...files.map((one) => ({ ...one, group: 'files' }))]) {
    counts[item.group] ??= { cases: 0, pass: 0 };
    counts[item.group].cases += 1;
    if (!failed.has(item.file)) counts[item.group].pass += 1;
  }
  for (const [file, found] of failed) console.log(`FAIL ${file}: ${found.join('; ')}`);
  for (const [group, { cases, pass }] of Object.entries(counts)) console.log(`${group}: ${pass} of ${cases} pass`);
  const total = Object.values(counts).reduce((sum, { cases, pass }) => ({ cases: sum.cases + cases, pass: sum.pass + pass }), { cases: 0, pass: 0 });
  console.log(`all: ${total.pass} of ${total.cases} pass`);
  process.exitCode = failed.size ? 1 : 0;
}

// The SubjectPublicKeyInfo of a certificate: the seventh element of its body (version,
// serial, signature, issuer, validity, subject, key), read with der.mjs's reader.
function spkiOfCertificate(der) {
  const at = (bytes, offset) => {
    let length = bytes[offset + 1];
    let start = offset + 2;
    if (length & 0x80) {
      const count = length & 0x7f;
      length = 0;
      for (let index = 0; index < count; index += 1) length = length * 256 + bytes[start + index];
      start += count;
    }
    return { start, end: start + length };
  };
  const body = at(der, at(der, 0).start);
  let offset = body.start;
  for (let index = 0; index < 6; index += 1) offset = at(der, offset).end;
  return der.subarray(offset, at(der, offset).end);
}
