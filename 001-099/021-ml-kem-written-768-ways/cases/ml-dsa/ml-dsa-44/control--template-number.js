const crypto = require('node:crypto');

// Make an ML-DSA key pair. The control: const crypto = require('node:crypto'). The name in a template literal, with the level as a number.
function run() {
  const level = 44;
  return crypto.generateKeyPairSync(`ml-dsa-${level}`);
}

module.exports = { run };
