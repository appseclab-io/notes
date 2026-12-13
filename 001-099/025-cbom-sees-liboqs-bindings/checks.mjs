// What every run and every build must show, and the code that checks it, shared by
// oracle.mjs and mutants.mjs. The checks use only what the programs printed, what
// readelf and nm found in them, and facts.mjs; never the name of a file.
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { BY_PUBLIC_KEY, SET_NAMES, SETS } from './facts.mjs';

const TWO = ['ML-KEM-768', 'ML-DSA-65'];

// The builds of build.sh: what pkg-config offers, and what oqs-sys's build.rs should
// do with it. The programs of a static build carry liboqs; those of a dynamic build
// need liboqs.so.7 (the soname of liboqs 0.13.0) from the system.
export const BUILDS = {
  A: { what: 'default features, no system liboqs', offered: 'none', exit: 0, link: 'static' },
  B: { what: 'default features, system liboqs 0.13.0', offered: '0.13.0', exit: 0, link: 'dynamic', searchDir: '/tools/liboqs-0.13.0/lib64' },
  C: { what: 'feature vendored, no system liboqs', offered: 'none', exit: 0, link: 'static' },
  D: { what: 'feature vendored, system liboqs 0.13.0', offered: '0.13.0', exit: 0, link: 'static' },
  E: { what: 'default features, system liboqs 0.16.0', offered: '0.16.0', exit: 0, link: 'static' },
  F: { what: 'default features, system liboqs 0.16.0, LIBOQS_NO_VENDOR=1', offered: '0.16.0', exit: 'fails', panic: 'The env variable LIBOQS_NO_VENDOR has been set but a suitable system liboqs could not be found.' },
};

// The runs of run-cases.sh: the liboqs the programs must run on (its version and the
// file the process maps; null when liboqs is inside the program), and the sets it has.
// quiet: liboqs-python must not warn (it warns when its liboqs has another version).
export const VARIANTS = {
  A: { lang: 'rust', build: 'A', what: 'build A', liboqs: '0.13.0', lib: null, available: SET_NAMES },
  B: { lang: 'rust', build: 'B', what: 'build B, run with the system liboqs 0.13.0', liboqs: '0.13.0', lib: '/tools/liboqs-0.13.0/lib64/liboqs.so.0.13.0', available: SET_NAMES },
  C: { lang: 'rust', build: 'C', what: 'build C', liboqs: '0.13.0', lib: null, available: SET_NAMES },
  D: { lang: 'rust', build: 'D', what: 'build D', liboqs: '0.13.0', lib: null, available: SET_NAMES },
  E: { lang: 'rust', build: 'E', what: 'build E', liboqs: '0.13.0', lib: null, available: SET_NAMES },
  'B-min': { lang: 'rust', build: 'B', what: 'build B, run with a liboqs 0.13.0 that has only ML-KEM-768 and ML-DSA-65', liboqs: '0.13.0', lib: '/tools/liboqs-0.13.0-min/lib64/liboqs.so.0.13.0', available: TWO },
  P1: { lang: 'python', what: 'OQS_INSTALL_PATH at liboqs 0.16.0', liboqs: '0.16.0', lib: '/tools028/liboqs/lib64/liboqs.so.0.16.0', available: SET_NAMES, quiet: true },
  P2: {
    lang: 'python',
    what: 'OQS_INSTALL_PATH at liboqs 0.16.0, liboqs 0.13.0 in the system',
    importFails: { warning: 'liboqs version (major, minor) 0.13.0 differs from liboqs-python version 0.16.0.2', error: '/tools/liboqs-0.13.0/lib64/liboqs.so.7: undefined symbol: OQS_SIG_supports_ctx_str' },
  },
  P3: { lang: 'python', only: ['p001'], what: 'no liboqs anywhere', installFails: { stdout: 'liboqs not found, installing it in /tmp/nowhere', stderr: "unable to access 'https://github.com/open-quantum-safe/liboqs/'" } },
  P4: { lang: 'python', what: 'OQS_INSTALL_PATH at liboqs 0.16.0, a liboqs 0.16.0 with only ML-KEM-768 and ML-DSA-65 in the system', liboqs: '0.16.0', lib: '/tools/liboqs-0.16.0-min/lib64/liboqs.so.0.16.0', available: TWO, quiet: true },
};

// How a program must fail when its liboqs lacks the set: the oqs crate returns
// AlgorithmDisabled; OQS_KEM_new and OQS_SIG_new return NULL; a program that calls
// the set's own functions does not start (the dynamic linker finds no symbol);
// liboqs-python raises MechanismNotEnabledError, and the search way finds nothing.
export function failureOf(entry, run) {
  const text = `${run.stdout}\n${run.stderr}`;
  if (/undefined symbol/.test(text)) return 'symbol missing';
  if (/AlgorithmDisabled/.test(text)) return 'AlgorithmDisabled';
  if (/returned NULL/.test(text)) return 'NULL';
  if (/MechanismNotEnabledError/.test(text)) return 'MechanismNotEnabledError';
  if (/StopIteration/.test(text)) return 'StopIteration';
  return 'other';
}
export function expectedFailure(entry) {
  if (entry.lang === 'python') return entry.way === 'search' ? 'StopIteration' : 'MechanismNotEnabledError';
  if (entry.way === 'ffi-function') return 'symbol missing';
  return entry.api === 'oqs-sys' ? 'NULL' : 'AlgorithmDisabled';
}

export const lastLine = (text) => String(text ?? '').trim().split('\n').pop() ?? '';
export function jsonLine(stdout) {
  for (const line of String(stdout ?? '').trim().split('\n').reverse()) {
    if (!line.startsWith('{')) continue;
    try {
      return JSON.parse(line);
    } catch {
      return null;
    }
  }
  return null;
}

// The problems of one run of one case; an empty list when it did what it must.
// variant is an entry of VARIANTS (a mutant may pass another).
export function checkRun(variant, entry, run) {
  if (!run) return ['not run'];
  if (variant.importFails) {
    return [
      run.exit === 0 && 'ran, but importing oqs must fail',
      !run.stderr.includes(variant.importFails.warning) && 'no warning about the version',
      !run.stderr.includes(variant.importFails.error) && `failed another way: ${lastLine(run.stderr)}`,
    ].filter(Boolean);
  }
  if (variant.installFails) {
    return [
      run.exit === 0 && 'ran, but there is no liboqs',
      !run.stdout.includes(variant.installFails.stdout) && 'did not say it installs liboqs',
      !run.stderr.includes(variant.installFails.stderr) && 'did not try to clone liboqs from GitHub',
    ].filter(Boolean);
  }
  if (variant.quiet && /warning/i.test(run.stderr)) return [`warns: ${run.stderr.split('\n').find((text) => /warning/i.test(text)).trim()}`];
  const set = entry.expect;
  if (set !== null && !variant.available.includes(set)) {
    if (run.exit === 0) return [`ran ${set}, which this liboqs does not have`];
    const failure = failureOf(entry, run);
    return failure === expectedFailure(entry) ? [] : [`failed with ${failure}, not ${expectedFailure(entry)}: ${lastLine(run.stderr)}`];
  }
  if (run.exit !== 0) return [`exit ${run.exit}: ${lastLine(run.stderr)}`];
  const line = jsonLine(run.stdout);
  if (!line) return ['no line of JSON'];
  const problems = [];
  if (line.liboqs !== variant.liboqs) problems.push(`runs on liboqs ${line.liboqs}, not ${variant.liboqs}`);
  if (line.lib !== variant.lib) problems.push(`maps ${line.lib ?? 'no liboqs file'}, not ${variant.lib ?? 'none'}`);
  if (set === null) {
    if (line.op !== null || line.name !== null) problems.push(`made a ${line.op} (${line.name})`);
    const note = entry.way === 'string' ? entry.set : null;
    const enabled = entry.way === 'enabled' ? variant.available.includes(entry.set) : null;
    // liboqs-python's is_kem_enabled and is_sig_enabled give liboqs's int, 1 or 0.
    const said = typeof line.enabled === 'number' ? line.enabled !== 0 : line.enabled;
    if (line.note !== note) problems.push(`note ${line.note}, not ${note}`);
    if (said !== enabled) problems.push(`enabled ${line.enabled}, not ${enabled}`);
    return problems;
  }
  const facts = SETS[set];
  if (line.op !== facts.op) problems.push(`made a ${line.op}, not a ${facts.op}`);
  const bySize = BY_PUBLIC_KEY[line.pk];
  if (bySize !== set) problems.push(`public key of ${line.pk} bytes, which is ${bySize ?? 'no set'}, not ${set}`);
  if (line.sk !== facts.secretKey) problems.push(`secret key of ${line.sk} bytes, not ${facts.secretKey}`);
  if (facts.op === 'kem') {
    if (line.ct !== facts.ciphertext) problems.push(`ciphertext of ${line.ct} bytes, not ${facts.ciphertext}`);
    if (line.ss !== facts.sharedSecret) problems.push(`shared secret of ${line.ss} bytes, not ${facts.sharedSecret}`);
    if (line.agree !== true) problems.push('the two sides do not agree');
  } else {
    if (line.sig !== facts.signature) problems.push(`signature of ${line.sig} bytes, not ${facts.signature}`);
    if (line.verified !== true) problems.push('the signature does not verify');
    if (line.tampered !== false) problems.push('the signature verifies on another message');
  }
  // The six ffi-function programs call the set's own functions and never ask liboqs
  // for a name: they print null. Every other program must print what liboqs says.
  const asks = entry.way !== 'ffi-function';
  if (asks ? line.name !== set : line.name !== null) problems.push(`liboqs calls it ${line.name}`);
  if (asks ? line.level !== facts.category : line.level !== null) problems.push(`liboqs claims category ${line.level}, not ${facts.category}`);
  return problems;
}

// What build.sh kept for a build.
export function readBuild(dir) {
  const read = (name) => (existsSync(join(dir, name)) ? readFileSync(join(dir, name), 'utf8') : '');
  return {
    exit: Number(read('exit.txt').trim() || 'NaN'),
    offered: read('pkgconfig.txt').trim(),
    output: read('oqs-sys-output.txt').split('\n').filter(Boolean),
    log: read('build.log'),
    programs: read('link.tsv').split('\n').filter(Boolean).map((row) => {
      const [bin, needed, defines, bytes] = row.split('\t');
      return { bin, needed: needed ? needed.split(',') : [], defines: Number(defines), bytes: Number(bytes) };
    }),
  };
}

// The problems of one build; an empty list when build.rs did what it says.
export function checkBuild(id, facts) {
  const build = BUILDS[id];
  const problems = [];
  if (facts.offered !== build.offered) problems.push(`pkg-config offered ${facts.offered}, not ${build.offered}`);
  if (build.exit === 'fails') {
    if (facts.exit === 0) problems.push('built, but must fail');
    if (!facts.log.includes(build.panic)) problems.push('failed without the panic of build.rs');
    return problems;
  }
  if (facts.exit !== 0) return [...problems, `cargo ended with ${facts.exit}`];
  if (facts.programs.length !== 104) problems.push(`${facts.programs.length} programs, not 104`);
  const link = facts.output.filter((line) => /^cargo:rustc-link-lib=.*oqs$/.test(line));
  if (build.link === 'static') {
    if (link.join() !== 'cargo:rustc-link-lib=static=oqs') problems.push(`build.rs linked ${link.join() || 'nothing'}, not static=oqs`);
    const dynamic = facts.programs.filter((program) => program.needed.some((name) => name.startsWith('liboqs')));
    const without = facts.programs.filter((program) => program.defines !== 1);
    if (dynamic.length) problems.push(`${dynamic.length} programs need a liboqs file`);
    if (without.length) problems.push(`${without.length} programs do not carry OQS_version`);
  } else {
    if (link.join() !== 'cargo:rustc-link-lib=oqs') problems.push(`build.rs linked ${link.join() || 'nothing'}, not the system oqs`);
    if (!facts.output.includes(`cargo:rustc-link-search=native=${build.searchDir}`)) problems.push(`no search path ${build.searchDir}`);
    const without = facts.programs.filter((program) => !program.needed.includes('liboqs.so.7'));
    const carry = facts.programs.filter((program) => program.defines !== 0);
    if (without.length) problems.push(`${without.length} programs do not need liboqs.so.7`);
    if (carry.length) problems.push(`${carry.length} programs carry OQS_version`);
  }
  return problems;
}

export function readRuns(path) {
  if (!existsSync(path)) return new Map();
  return new Map(readFileSync(path, 'utf8').split('\n').filter(Boolean).map((line) => JSON.parse(line)).map((run) => [run.id, run]));
}

export function casesOf(manifest, variant) {
  return manifest.cases.filter((entry) => entry.lang === variant.lang && (!variant.only || variant.only.includes(entry.id)));
}
