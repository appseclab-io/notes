// Reads the CBOMs of cboms/ against manifest.json and prints what each scan says of
// each case, of the controls, and of liboqs itself; then sets what the SBOMs say of
// liboqs beside what the builds and the runs put in the programs. Writes
// verdicts.csv. Run it from this folder, after oracle.mjs: node read-matrix.mjs
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { readCbom } from './cbom.mjs';
import { BUILDS, jsonLine, readBuild, readRuns, VARIANTS } from './checks.mjs';
import { SETS } from './facts.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(readFileSync(join(HERE, 'manifest.json'), 'utf8'));
const MASTER = 'cdb9f7ae7';
const CONTROLS = ['controls/rust/src/main.rs', 'controls/python/c001.py'];
const known = new Set([...manifest.cases.map((entry) => entry.file), 'rust/src/lib.rs', 'python/report.py', ...CONTROLS]);
const PREFIXES = ['', 'rust/', 'python/', 'controls/rust/', 'controls/python/'];

// [id, title, languages it covers, file of cboms/]
const CODE_SCANS = [
  ['cases-13.9.0', 'cdxgen 13.9.0 --include-crypto, cases/', ['rust', 'python']],
  [`cases-${MASTER}`, 'cdxgen master --include-crypto, cases/', ['rust', 'python']],
  ['rust-cbom-13.9.0', 'cdxgen 13.9.0 cbom -t rust', ['rust']],
  [`rust-cbom-${MASTER}`, 'cdxgen master cbom -t rust', ['rust']],
  ['python-cbom-13.9.0', 'cdxgen 13.9.0 cbom -t python', ['python']],
  [`python-cbom-${MASTER}`, 'cdxgen master cbom -t python', ['python']],
  ['cases-theia', 'CBOMkit-theia dir, cases/', ['rust', 'python']],
  ['python-sonar', 'sonar-cryptography 1.7.0 (SonarQube 26.4)', ['python']],
];
const CONTROL_SCANS = [
  ['controls-rust-cbom-13.9.0', 'cdxgen 13.9.0 cbom -t rust', 'controls/rust/src/main.rs'],
  [`controls-rust-cbom-${MASTER}`, 'cdxgen master cbom -t rust', 'controls/rust/src/main.rs'],
  ['controls-python-cbom-13.9.0', 'cdxgen 13.9.0 cbom -t python', 'controls/python/c001.py'],
  [`controls-python-cbom-${MASTER}`, 'cdxgen master cbom -t python', 'controls/python/c001.py'],
  ['python-sonar', 'sonar-cryptography 1.7.0', 'controls/python/c001.py'],
];
const load = (id) => {
  const path = join(HERE, 'cboms', `${id}.json`);
  return existsSync(path) && readFileSync(path, 'utf8').trim() ? readCbom(path, known, PREFIXES) : null;
};
const scans = Object.fromEntries([...new Set([...CODE_SCANS, ...CONTROL_SCANS].map(([id]) => id))].map((id) => [id, load(id)]));

// The verdict for a case that runs `set`: what the entries on its file say.
function verdictOf(assets, set) {
  const algorithms = assets.filter((asset) => asset.kind === 'algorithm');
  const named = new Set(algorithms.flatMap((asset) => asset.sets));
  if (named.has(set)) return named.size === 1 ? 'right' : 'more';
  if (named.size) return 'wrong';
  if (algorithms.some((asset) => asset.family === SETS[set].family || asset.old)) return 'family';
  if (assets.length) return 'material only';
  return 'none';
}
const ORDER = ['right', 'more', 'wrong', 'family', 'material only', 'none'];
const tally = (list) => {
  const counts = new Map();
  for (const item of list) counts.set(item, (counts.get(item) ?? 0) + 1);
  return [...counts].sort(([a], [b]) => (ORDER.indexOf(a) + 1 || 99) - (ORDER.indexOf(b) + 1 || 99) || a.localeCompare(b)).map(([item, n]) => `${item} ${n}`).join(', ') || 'nothing';
};
const out = [];
const say = (...lines) => out.push(...(lines.length ? lines : ['']));

// ---------------------------------------------------------------------------
say('== 0. The scans: exit codes, and why a scan failed');
const exits = readFileSync(join(HERE, 'work/scan/exits.txt'), 'utf8').trim().split('\n').map((line) => line.split(': exit '));
for (const [name, code] of exits.filter(([, code]) => code !== '0')) {
  const log = readFileSync(join(HERE, 'work/scan', `${name}.log`), 'utf8');
  const path = /instancePath: '([^']+)'/.exec(log)?.[1];
  const message = /message: '([^']+)'/.exec(log)?.[1];
  if (!path) {
    say(`  ${name}: exit ${code}`);
    continue;
  }
  // The array the schema refused, the component that holds it, and the items in it twice.
  const cbom = JSON.parse(readFileSync(join(HERE, 'cboms', `${name}.json`), 'utf8'));
  const keys = path.split('/').slice(1);
  const items = keys.reduce((value, key) => value?.[key], cbom) ?? [];
  const holder = keys.slice(0, -1).reduce((value, key) => value?.[key], cbom) ?? {};
  const counts = new Map();
  for (const item of items) counts.set(JSON.stringify(item), (counts.get(JSON.stringify(item)) ?? 0) + 1);
  const twice = [...counts].filter(([, n]) => n > 1).map(([item]) => JSON.parse(item).name).sort();
  say(`  ${name}: exit ${code}, the CBOM is written but fails the schema at ${path}: ${message}`);
  say(`    there: the source files of ${holder.name}@${holder.version}, ${items.length} items, ${twice.length} of them twice (${twice.join(', ')})`);
}
say(`  the other ${exits.filter(([, code]) => code === '0').length} scans: exit 0`);
// cdxgen's cbom runs `cargo check --all-features` (--deep); when it fails, the scan goes on.
for (const [name] of exits) {
  const log = readFileSync(join(HERE, 'work/scan', `${name}.log`), 'utf8');
  if (log.includes('Error running the cargo command')) say(`  ${name}: cargo failed during the scan: ${/error\[E\d+\][^\n]*/.exec(log)?.[0] ?? 'no error line'}`);
}
// The Sonar scan runs apart (sonar-scan.sh) and keeps what the scanner said of itself.
const sonarSaid = join(HERE, 'cboms', 'python-sonar.txt');
if (existsSync(sonarSaid)) say(`  python-sonar (sonar-scan.sh): ${readFileSync(sonarSaid, 'utf8').trim().split('\n').join('; ')}`);

say('', '== 1. The programs: what each scan says of the set each one runs');
const verdicts = {};
for (const lang of ['rust', 'python']) {
  const uses = manifest.cases.filter((entry) => entry.lang === lang && entry.kind === 'use');
  const negatives = manifest.cases.filter((entry) => entry.lang === lang && entry.kind === 'negative');
  for (const [id, title, langs] of CODE_SCANS.filter(([, , langs]) => langs.includes(lang))) {
    const scan = scans[id];
    if (!scan) {
      say(`  ${lang.padEnd(6)} ${title.padEnd(44)} no CBOM`);
      continue;
    }
    for (const entry of [...uses, ...negatives]) {
      const assets = scan.assetsOfFile.get(entry.file) ?? [];
      verdicts[entry.id] ??= {};
      if (entry.kind === 'use') verdicts[entry.id][id] = verdictOf(assets, entry.set);
      else {
        const named = [...new Set(assets.filter((asset) => asset.kind === 'algorithm').flatMap((asset) => asset.sets))].sort();
        verdicts[entry.id][id] = named.length ? `names ${named.join(' + ')}` : assets.length ? 'material only' : 'none';
      }
    }
    say(`  ${lang.padEnd(6)} ${title.padEnd(44)} ${uses.length} that run a set: ${tally(uses.map((entry) => verdicts[entry.id][id]))}`);
    say(`  ${''.padEnd(6)} ${''.padEnd(44)} ${negatives.length} that run none of the named set: ${tally(negatives.map((entry) => verdicts[entry.id][id]))}`);
  }
}
say('  right = an algorithm entry names the set the program runs; family = ML-KEM or ML-DSA without the set; material only = a key or secret entry, no algorithm');

say('', '== 2. Every cryptographic entry of the scans of code, and where it points');
for (const [id, title] of CODE_SCANS) {
  const scan = scans[id];
  if (!scan) continue;
  if (scan.assets.length === 0) {
    say(`  ${title}: no cryptographic entry`);
    continue;
  }
  say(`  ${title}: ${scan.assets.length} entries`);
  for (const asset of [...scan.assets].sort((a, b) => a.name.localeCompare(b.name))) {
    const cases = asset.files.map((file) => manifest.cases.find((entry) => entry.file === file)).filter(Boolean);
    const ways = [...new Set(cases.map((entry) => `${entry.lang} ${entry.way}`))].sort().join(', ');
    const others = asset.files.filter((file) => !cases.some((entry) => entry.file === file));
    say(`    ${asset.name} (${asset.kind}${asset.sets.length ? `, ${asset.sets.join(' + ')}` : ''}): ${cases.length} programs${ways ? ` (${ways})` : ''}${others.length ? `; also ${others.join(', ')}` : ''}${asset.files.length ? '' : '; no location'}`);
  }
}

say('', '== 3. The controls: RSA-2048 and SHA-256 through crates and modules the scanners know');
for (const [id, title, file] of CONTROL_SCANS) {
  const scan = scans[id];
  if (!scan) {
    say(`  ${file.padEnd(26)} ${title.padEnd(30)} no CBOM`);
    continue;
  }
  const assets = scan.assetsOfFile.get(file) ?? [];
  say(`  ${file.padEnd(26)} ${title.padEnd(30)} ${assets.map((asset) => `${asset.name} (${asset.kind})`).sort().join(', ') || 'nothing'}`);
}

// ---------------------------------------------------------------------------
say('', '== 4. What the SBOMs say of liboqs and its bindings');
const SBOM_SCANS = [
  ['cases-13.9.0', 'cdxgen 13.9.0 --include-crypto, cases/'],
  [`cases-${MASTER}`, 'cdxgen master --include-crypto, cases/'],
  ['rust-cbom-13.9.0', 'cdxgen 13.9.0 cbom -t rust'],
  [`rust-cbom-${MASTER}`, 'cdxgen master cbom -t rust'],
  ['rust-vendored-cbom-13.9.0', 'cdxgen 13.9.0 cbom -t rust, features = ["vendored"] in Cargo.toml'],
  [`rust-vendored-cbom-${MASTER}`, 'cdxgen master cbom -t rust, features = ["vendored"] in Cargo.toml'],
  ['python-cbom-13.9.0', 'cdxgen 13.9.0 cbom -t python'],
  [`python-cbom-${MASTER}`, 'cdxgen master cbom -t python'],
];
const describe = (library) => {
  const parts = [`${library.name}${library.version ? `@${library.version}` : ''}`];
  if (library.purl) parts.push(library.purl);
  if (library.scope) parts.push(`scope ${library.scope}`);
  if (library.linkage) parts.push(`linkage ${library.linkage}${library.linkageEvidence ? ` (${library.linkageEvidence})` : ''}`);
  if (library.external) parts.push('isExternal');
  if (library.providedBy) parts.push(`provided by ${library.providedBy}`);
  return parts.join(', ');
};
const sbom = {};
for (const [id, title] of SBOM_SCANS) {
  const scan = scans[id] ?? load(id);
  sbom[id] = scan;
  if (!scan) {
    say(`  ${title}: no SBOM`);
    continue;
  }
  const native = scan.libraries.filter((library) => library.purl.startsWith('pkg:generic/'));
  const bindings = scan.libraries.filter((library) => /oqs/i.test(library.name) && !library.purl.startsWith('pkg:generic/'));
  say(`  ${title}: ${scan.libraries.length} components that are not cryptographic assets; about liboqs:`);
  for (const library of [...bindings, ...native]) say(`    ${describe(library)}`);
}
say('  of the programs (cdxgen -t binary --include-crypto on r001 of each build):');
const binary = {};
for (const id of ['A', 'B', 'C', 'D', 'E']) {
  for (const version of ['13.9.0', MASTER]) {
    const scan = load(`bin-${id}-${version}`);
    binary[`${id}-${version}`] = scan;
    say(`    build ${id}, cdxgen ${version === MASTER ? 'master' : version}: ${scan ? scan.libraries.map((library) => library.name + (library.version ? `@${library.version}` : '')).sort().join(', ') || 'no component' : 'no SBOM'}${scan?.assets.length ? `; ${scan.assets.length} cryptographic entries` : ''}`);
  }
}

say('', '== 5. The liboqs in the programs, beside what the SBOMs say');
// What a variant's runs loaded, from their JSON lines; when no run printed one, why
// (the import or the install that the oracle expects to fail).
const liboqsOf = (variantId) => {
  const variant = VARIANTS[variantId];
  const runs = [...readRuns(join(HERE, 'work/runs', `${variantId}.jsonl`)).values()];
  const sets = variant.available && variant.available.length < Object.keys(SETS).length ? ` (only ${variant.available.join(' and ')})` : '';
  const seen = new Set(runs.map((run) => jsonLine(run.stdout)).filter(Boolean).map((line) => `liboqs ${line.liboqs} ${line.lib ? `from ${line.lib}${sets}` : 'inside the program'}`));
  if (seen.size) return [...seen].join('; ');
  if (variant.importFails) return `nothing: import oqs fails (${variant.importFails.error})`;
  if (variant.installFails) return 'nothing: liboqs-python tries to download and build liboqs';
  return 'nothing';
};
const nativeOf = (id) => (sbom[id]?.libraries ?? []).filter((library) => library.purl.startsWith('pkg:generic/oqs'));
const sourceSays = nativeOf('rust-cbom-13.9.0');
const vendoredSays = nativeOf('rust-vendored-cbom-13.9.0');
const show = (libraries) => libraries.map((library) => `${library.purl}, linkage ${library.linkage}${library.external ? ', isExternal' : ''}`).join('; ') || 'no liboqs';
const binaryOf = (id) => {
  const names = (binary[`${id}-13.9.0`]?.libraries ?? []).filter((library) => /oqs/i.test(library.name)).map((library) => library.purl || library.name);
  return names.length ? names.join(', ') : 'no liboqs';
};
say(`  the SBOM of the source (cbom -t rust; one Cargo.toml and Cargo.lock for every build): ${show(sourceSays)}`);
say(`  the same, with features = ["vendored"] written in Cargo.toml: ${show(vendoredSays)}`);
for (const [id, build] of Object.entries(BUILDS)) {
  const facts = readBuild(join(HERE, 'work/builds', id));
  if (facts.exit !== 0) {
    say(`  build ${id} (${build.what}): failed in the build script of oqs-sys, no program`);
    continue;
  }
  const linked = facts.output.some((line) => line === 'cargo:rustc-link-lib=static=oqs') ? 'static' : 'dynamic';
  const runs = Object.entries(VARIANTS).filter(([, variant]) => variant.build === id).map(([variantId]) => `run ${variantId}: ${liboqsOf(variantId)}`);
  const said = sourceSays.map((library) => library.linkage).join(',');
  say(`  build ${id} (${build.what}): linked ${linked}; ${runs.join('; ')}`);
  const written = /feature vendored/.test(build.what) ? vendoredSays.map((library) => library.linkage).join(',') : null;
  const alsoWritten = written ? `; with the feature written in Cargo.toml: ${written}, ${written === linked ? 'right' : 'wrong'}` : '';
  say(`    linkage in the SBOM of the source: ${said || 'none'}, ${said === linked ? 'right' : 'wrong'}${alsoWritten}; the SBOM of the program: ${binaryOf(id)}`);
}
say(`  Python, the SBOM of the source (cbom -t python): ${(sbom['python-cbom-13.9.0']?.libraries ?? []).map(describe).join('; ') || 'no SBOM'}`);
for (const variantId of ['P1', 'P2', 'P3', 'P4']) say(`    run ${variantId} (${VARIANTS[variantId].what}): ${liboqsOf(variantId)}`);

const text = out.join('\n') + '\n';
process.stdout.write(text);

const ids = CODE_SCANS.map(([id]) => id);
const rows = [['id', 'lang', 'kind', 'way', 'set', 'runs', ...ids].join(',')];
for (const entry of manifest.cases) rows.push([entry.id, entry.lang, entry.kind, entry.way, entry.set, entry.expect ?? '', ...ids.map((id) => verdicts[entry.id]?.[id] ?? '')].join(','));
writeFileSync(join(HERE, 'verdicts.csv'), rows.join('\n') + '\n');
