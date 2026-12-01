// A second oracle, to check the first. It never exports a key. Every
// operation of a run gets the same input (the same message with the same IV,
// or the same peer public key), so two operations give the same output exactly
// when they used the same key. It keeps a SHA-256 of each output, counts the
// distinct ones, and compares that count with oracle.json, run by run.
//
//   node cross-check.mjs                              every run of oracle.json
//   node cross-check.mjs --one <file> <kind> <caller> <shape>
//
// Run it from this folder, after oracle.mjs.
import { execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';

const OPERATIONS = 8;
const digest = (bytes) => createHash('sha256').update(Buffer.from(bytes)).digest('hex');

if (process.argv[2] === '--one') {
  const [file, kind, caller, shape = 'batch'] = process.argv.slice(3);
  const subtle = globalThis.crypto.subtle;
  const subtleProto = Object.getPrototypeOf(subtle);
  const cryptoProto = Object.getPrototypeOf(globalThis.crypto);
  const original = { encrypt: subtleProto.encrypt, deriveBits: subtleProto.deriveBits, random: cryptoProto.getRandomValues };
  const outputs = [];
  // A request for 12 random bytes is the IV of an encryption: all zeros, so
  // the IV never changes. The 16-byte salts and the 32-byte keys stay random.
  cryptoProto.getRandomValues = function getRandomValues(array) {
    return array.byteLength === 12 ? array.fill(0) : original.random.call(this, array);
  };
  subtleProto.encrypt = async function encrypt(algorithm, key, data) {
    const result = await original.encrypt.call(this, algorithm, key, data);
    if (algorithm?.name === 'AES-GCM') {
      outputs.push(digest(result));
    }
    return result;
  };
  subtleProto.deriveBits = async function deriveBits(algorithm, key, length) {
    const result = await original.deriveBits.call(this, algorithm, key, length);
    if (algorithm?.name === 'X25519') {
      outputs.push(digest(result));
    }
    return result;
  };
  const PKCS8_X25519 = Buffer.from('302e020100300506032b656e04220420', 'hex');
  const fixedBytes = kind === 'x25519' ? Buffer.concat([PKCS8_X25519, randomBytes(32)]) : randomBytes(32);
  const supply = () =>
    caller === 'fixed' ? Buffer.from(fixedBytes) : kind === 'x25519' ? Buffer.concat([PKCS8_X25519, randomBytes(32)]) : randomBytes(32);
  const one =
    kind === 'x25519'
      ? (await subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])).publicKey
      : new TextEncoder().encode('the same message every time');
  const messages = Array.from({ length: OPERATIONS }, () => one);
  let error;
  try {
    const module = await import(pathToFileURL(`cases/${file}`).href);
    if (typeof module.main === 'function') {
      if (shape === 'single') {
        for (const message of messages) {
          await module.main([message], supply);
        }
      } else if (shape === 'concurrent') {
        await Promise.all(messages.map((message) => module.main([message], supply)));
      } else {
        await module.main(messages, supply);
      }
    }
  } catch (caught) {
    error = String(caught?.message || caught);
  }
  console.log(JSON.stringify({ file, caller, shape, operations: outputs.length, distinctOutputs: new Set(outputs).size, ...(error ? { error } : {}) }));
} else {
  const manifest = JSON.parse(readFileSync('manifest.json', 'utf8'));
  const oracle = JSON.parse(readFileSync('oracle.json', 'utf8'));
  const env = { ...process.env, ...JSON.parse(readFileSync('fixtures/env.json', 'utf8')) };
  const self = fileURLToPath(import.meta.url);
  let runs = 0;
  let agree = 0;
  const differ = [];
  const check = (id, file, kind, measured) => {
    const out = execFileSync(process.execPath, [self, '--one', file, kind, measured.caller, measured.shape], { env, encoding: 'utf8' });
    const second = JSON.parse(out.trim().split('\n').pop());
    runs++;
    if (!second.error && second.operations === measured.operations && second.distinctOutputs === measured.distinct) {
      agree++;
    } else {
      differ.push(`${id} (${measured.shape}, ${measured.caller}): keys ${measured.distinct}, outputs ${second.distinctOutputs}${second.error ? `, ${second.error}` : ''}`);
    }
  };
  for (const entry of manifest.cases) {
    for (const measured of oracle.cases[entry.id].runs) {
      check(entry.id, entry.file, entry.kind, measured);
    }
  }
  // The controls that export main; the scripts at the top level read their
  // own inputs, which this oracle cannot make equal.
  const withMain = manifest.controls.filter((c) => /lazy|rotate|same-bytes/.test(c.id));
  for (const control of withMain) {
    for (const measured of oracle.controls[control.id].runs) {
      check(`controls/${control.id}`, control.file, control.kind, measured);
    }
  }
  console.log(`runs checked: ${runs} (${manifest.cases.length} files and ${withMain.length} controls)`);
  console.log(`distinct outputs equal to the distinct keys of oracle.json: ${agree} of ${runs}`);
  for (const line of differ) {
    console.log(`  differs: ${line}`);
  }
}
