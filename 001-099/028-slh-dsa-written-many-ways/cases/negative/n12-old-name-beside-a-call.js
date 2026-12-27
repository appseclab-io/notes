const crypto = require('node:crypto');

// What this service made before. Kept for a sentence in the answer.
const previous = 'slh-dsa-shake-128f';

function run() {
  return { keys: crypto.generateKeyPairSync('slh-dsa-shake-256f'), note: `keys were ${previous} until 2026` };
}

module.exports = { run };
