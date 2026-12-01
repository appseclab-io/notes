const crypto = require('node:crypto');

// Make an ML-KEM key pair. The control: const crypto = require('node:crypto'). The name in a template literal, with the level as a number.
function run() {
  const level = 1024;
  return crypto.generateKeyPairSync(`ml-kem-${level}`);
}

module.exports = { run };
