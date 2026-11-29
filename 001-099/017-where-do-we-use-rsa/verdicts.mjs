// Prints what the three compliance checks of CBOMkit answered for the CBOM of uses/,
// entry by entry and then case by case. Every case is a use of RSA, so the answer
// that follows from the algorithm is the same for all 31: not quantum-safe.
//
// usage: node verdicts.mjs cases.json <work folder of run.sh> <set>
// A set is one CBOM and the two files cut from it: released (cdxgen 13.9.0) or merged.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const [casesPath, work, set] = process.argv.slice(2);
const load = (...parts) => JSON.parse(readFileSync(join(...parts), 'utf8'));
const cases = load(casesPath);
const FILES = ['as-written', 'crypto-only', 'algorithms-only'];
const LEVEL = { 1: 'Not Quantum Safe', 2: 'Unknown', 3: 'Quantum Safe', 4: 'Not Applicable' };
const AS_LEVEL = { 'quantum-vulnerable': 'Not Quantum Safe', 'quantum-safe': 'Quantum Safe', NA: 'Not Applicable' };
const row = (...cells) => console.log(cells.join('\t'));

// Each check, as a function from a file to { status, global, verdicts: bom-ref -> [level] }
function gather(findings, ref, level) {
  const verdicts = new Map();
  for (const finding of findings) verdicts.set(finding[ref], [...(verdicts.get(finding[ref]) ?? []), level(finding)]);
  return verdicts;
}
const policy = (version) => (file) => {
  const findings = load(work, 'answers', `policy-${version}`, set, `${file}.json`).policies?.quantum_safe?.findings ?? [];
  return { status: 'ran', count: findings.length, verdicts: gather(findings, 'bom-ref', (finding) => `${AS_LEVEL[finding.result] ?? finding.result} (rule ${finding.rule})`) };
};
const backend = (mode) => (file) => {
  const status = readFileSync(join(work, 'answers', mode, set, `${file}.status`), 'utf8').trim();
  if (status !== '200') return { status: `HTTP ${status}`, verdicts: new Map() };
  const report = load(work, 'answers', mode, set, `${file}.json`);
  return { status: 'HTTP 200', count: report.findings.length, global: report.globalComplianceStatus, verdicts: gather(report.findings, 'bomRef', (finding) => LEVEL[finding.levelId]) };
};
const frontend = (file) => {
  const report = load(work, 'answers', 'frontend', set, `${file}.json`);
  if (report.error) return { status: 'error', verdicts: new Map() };
  return { status: 'ran', count: report.findings.length, global: report.globalComplianceStatus, verdicts: gather(report.findings, 'bomRef', (finding) => LEVEL[finding.levelId]) };
};
const CHECKS = [
  ['sample policy, release 2.3.0', policy('release')],
  ['sample policy, main', policy('main')],
  ["backend's own check", backend('backend')],
  ['backend with the sample policy', backend('backend-policy')],
  ["frontend's local check", frontend],
];

console.log('-- What each file gets');
row('file', 'components', ...CHECKS.map(([name]) => name));
for (const file of FILES) {
  const components = load(work, 'in', set, `${file}.json`).components.length;
  row(`${file}.json`, components, ...CHECKS.map(([, check]) => {
    const answer = check(file);
    if (answer.count === undefined) return answer.status;
    return `${answer.status === 'ran' ? '' : `${answer.status}, `}${answer.count} findings${answer.global === undefined ? '' : `, globalComplianceStatus ${answer.global}`}`;
  }));
}

// Entry by entry, each check is read on the largest file it answered
const answers = CHECKS.map(([name, check]) => {
  const file = FILES.find((candidate) => check(candidate).count !== undefined);
  return { name, file, ...check(file) };
});
const assets = load(work, 'in', set, 'crypto-only.json').components;
const values = (component, name) => (component.properties ?? []).filter((property) => property.name === name).map((property) => property.value);
const isAlgorithm = (component) => component.cryptoProperties.assetType === 'algorithm';
const everyEntryAt = (entry) => assets.filter((component) => values(component, 'cdx:crypto:sourceLocation').some((location) => location.startsWith(`${entry.file}:`)));
// A case is judged by the algorithm entries at its call: a key entry is not an algorithm, and the checks sort algorithms
const atCall = (entry) => everyEntryAt(entry).filter(isAlgorithm);
const verdict = (answer, component) => (answer.verdicts.get(component['bom-ref']) ?? ['no finding']).join(' + ');
const algorithm = (component) => component.cryptoProperties.algorithmProperties ?? {};
const said = (component) => (component.cryptoProperties.assetType === 'algorithm' ? algorithm(component).primitive ?? 'none' : '-');
// The same three fields read-cbom.mjs reads to tell whether an entry says RSA
const saysRsa = (component) =>
  /rsa/i.test(component.name) ||
  (component.cryptoProperties.oid ?? '').startsWith('1.2.840.113549.1.1.') ||
  component.cryptoProperties.oid === '2.5.8.1.1' ||
  /^RSA/.test(algorithm(component).algorithmFamily ?? '');

console.log('\n-- Each cryptographic entry');
console.log(answers.map((answer) => `${answer.name}: read on ${answer.file}.json`).join('; '));
row('n', 'name', 'asset type', 'primitive', 'nistQuantumSecurityLevel', ...answers.map((answer) => answer.name), 'cases with a call here');
assets.forEach((component, index) => {
  const using = cases.filter((entry) => everyEntryAt(entry).includes(component)).map((entry) => entry.id);
  row(String(index + 1).padStart(2, '0'), component.name.replace(/@.*$/, ''), component.cryptoProperties.assetType, said(component), algorithm(component).nistQuantumSecurityLevel ?? '-', ...answers.map((answer) => verdict(answer, component)), using.join(' ') || '-');
});
for (const answer of answers) {
  const levels = assets.map((component) => verdict(answer, component).replace(/ \(rule [^)]*\)/g, ''));
  console.log(`${answer.name}: ${[...new Set(levels)].map((level) => `${level} ${levels.filter((value) => value === level).length}`).join(', ')}`);
}

console.log('\n-- Each case: is its RSA reported?');
console.log('RSA reported: an algorithm entry at the call that says RSA is called Not Quantum Safe. another entry reported: only an entry that does not say RSA is. no verdict: there are algorithm entries at the call and none is. not listed: no algorithm entry at the call.');
const isReported = (answer, component) => verdict(answer, component).includes('Not Quantum Safe');
function state(answer, entry) {
  const found = atCall(entry);
  if (!found.length) return 'not listed';
  if (found.some((component) => saysRsa(component) && isReported(answer, component))) return 'RSA reported';
  if (found.some((component) => isReported(answer, component))) return 'another entry reported';
  return 'no verdict';
}
row('case', 'what RSA does', 'algorithm entries at the call', ...answers.map((answer) => answer.name));
for (const entry of cases) {
  row(entry.id, `${entry.role}: ${entry.does}`, atCall(entry).map((component) => component.name).join('; ') || '-', ...answers.map((answer) => state(answer, entry)));
}
const agree = cases.every((entry) => new Set(answers.map((answer) => state(answer, entry))).size === 1);
console.log(`the five answers are the same for every case: ${agree ? 'yes' : 'no'}`);

const STATES = ['RSA reported', 'another entry reported', 'no verdict', 'not listed'];
const groups = [...new Set(cases.map((entry) => entry.group))];
for (const answer of agree ? [answers[2]] : answers) {
  console.log(`\n-- Counted by group${agree ? '' : `: ${answer.name}`}`);
  row('group', 'cases', ...STATES);
  for (const group of [...groups, 'all']) {
    const list = cases.filter((entry) => group === 'all' || entry.group === group);
    row(group, list.length, ...STATES.map((value) => list.filter((entry) => state(answer, entry) === value).length));
  }
  for (const value of STATES) {
    console.log(`${value}: ${cases.filter((entry) => state(answer, entry) === value).map((entry) => entry.id).join(' ') || 'none'}`);
  }
}
