const crypto = require('node:crypto');

// What this service made before. Kept for a sentence in the answer.
const previous = 'ml-kem-512';

function run() {
  return { keys: crypto.generateKeyPairSync('ml-kem-1024'), note: `keys were ${previous} until 2026` };
}

module.exports = { run };
