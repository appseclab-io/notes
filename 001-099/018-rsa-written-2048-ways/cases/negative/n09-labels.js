// What the settings screen shows for each algorithm name.
const LABELS = { RS256: 'RSA with SHA-256', PS256: 'RSA-PSS with SHA-256', ES256: 'ECDSA with P-256' };

function run() {
  return Object.keys(LABELS).map((name) => `${name}: ${LABELS[name]}`);
}

module.exports = { run };
