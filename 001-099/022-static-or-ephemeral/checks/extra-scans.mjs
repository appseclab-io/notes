// Two checks on the scan the lab keeps (cboms/cbom-2547b2e.json), run by
// extra-checks.sh inside the image, with the cdxgen source set up in /tmp/cdx:
//
//   alone      each file of the grid scanned by itself (with cases/lib beside
//              it only when the file imports it)
//   settings   the whole folder scanned with other settings
//
// Each prints in how many of the 216 files the key entry at the making call
// has the same keyScope and keyOrigin as in the kept scan.
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';

const manifest = JSON.parse(readFileSync('/lab/manifest.json', 'utf8'));
const prop = (c, name) => (c.properties || []).filter((p) => p.name === name).map((p) => p.value);
function entries(path) {
  const cbom = JSON.parse(readFileSync(path, 'utf8'));
  const byLine = new Map();
  let total = 0;
  for (const c of cbom.components || []) {
    if (c.cryptoProperties?.assetType !== 'related-crypto-material') {
      continue;
    }
    total++;
    for (const location of prop(c, 'cdx:crypto:sourceLocation')) {
      const [file, line] = location.split(':');
      const list = byLine.get(`${file}:${line}`) || [];
      list.push({
        material: c.cryptoProperties.relatedCryptoMaterialProperties?.type,
        scope: prop(c, 'cdx:crypto:keyScope').join('+'),
        origin: prop(c, 'cdx:crypto:keyOrigin').join('+'),
      });
      byLine.set(`${file}:${line}`, list);
    }
  }
  return { byLine, total, packages: (cbom.components || []).filter((c) => c.type === 'library').length };
}
const read = (set, c) => {
  const found = (set.byLine.get(`${c.file}:${c.siteLine}`) || []).filter((e) => e.material === manifest.kinds[c.kind].material);
  return found.length ? `${found[0].scope}/${found[0].origin}` : 'no entry';
};
const kept = entries('/lab/cboms/cbom-2547b2e.json');
const cdxgen = (args) => {
  try {
    execFileSync('node', ['/tmp/cdx/bin/cdxgen.js', ...args], { stdio: 'ignore', cwd: '/tmp', timeout: 900000 });
  } catch {
    // The comparison below says so when no CBOM was written.
  }
};
const BASE = ['--include-crypto', '--spec-version', '1.7'];

if (process.argv[2] === 'alone') {
  let same = 0;
  const differ = [];
  for (const c of manifest.cases) {
    rmSync('/tmp/one', { recursive: true, force: true });
    mkdirSync(dirname(join('/tmp/one', c.file)), { recursive: true });
    cpSync(join('/lab/cases', c.file), join('/tmp/one', c.file));
    if (c.flow === 'other-module') {
      cpSync('/lab/cases/lib', '/tmp/one/lib', { recursive: true });
    }
    const out = '/tmp/alone.json';
    rmSync(out, { force: true });
    cdxgen([...BASE, '-o', out, '/tmp/one']);
    const alone = existsSync(out) ? read(entries(out), c) : 'no CBOM';
    if (alone === read(kept, c)) {
      same++;
    } else {
      differ.push(`${c.id}: together ${read(kept, c)}, alone ${alone}`);
    }
  }
  console.log(`each file scanned alone: the same keyScope and keyOrigin as in the scan of the folder in ${same} of ${manifest.cases.length}`);
  for (const line of differ) {
    console.log(`  differs: ${line}`);
  }
} else {
  // [name, arguments, what to put at the root of the copy]
  const settings = [
    ['a package.json (type module, no dependency) at the root', BASE, 'own'],
    ['-t js', ['-t', 'js', ...BASE], null],
    ['--deep', ['--deep', ...BASE], null],
    ['--evidence --deep (what the image\'s cbom shortcut adds)', ['--evidence', '--deep', ...BASE], null],
    ['--evidence --deep, with the package.json and lock file of the lab of note 015 at the root', ['--evidence', '--deep', ...BASE], '015'],
  ];
  for (const [name, args, root] of settings) {
    rmSync('/tmp/all', { recursive: true, force: true });
    cpSync('/lab/cases', '/tmp/all', { recursive: true });
    if (root === 'own') {
      writeFileSync('/tmp/all/package.json', `${JSON.stringify({ name: 'lab-022-cases', version: '1.0.0', private: true, type: 'module' })}\n`);
    }
    if (root === '015') {
      cpSync('/keys015/package.json', '/tmp/all/package.json');
      cpSync('/keys015/package-lock.json', '/tmp/all/package-lock.json');
    }
    const out = '/tmp/settings.json';
    rmSync(out, { force: true });
    cdxgen([...args, '-o', out, '/tmp/all']);
    if (!existsSync(out)) {
      console.log(`${name}: no CBOM written`);
      continue;
    }
    const set = entries(out);
    const same = manifest.cases.filter((c) => read(set, c) === read(kept, c)).length;
    console.log(`${name}: ${set.packages} packages, ${set.total} key entries; the same keyScope and keyOrigin in ${same} of ${manifest.cases.length}`);
  }
}
