const crypto = require('node:crypto');

// Writes a sentence for the audit page. It makes no key.
function describe(type = 'ml-kem-512') {
  return `until 2026 the keys were ${type}`;
}

function run() {
  return { note: describe(), keys: crypto.generateKeyPairSync('ml-kem-1024') };
}

module.exports = { run };
