const crypto = require('node:crypto');

// Make an SLH-DSA key pair. The control: const crypto = require('node:crypto'). The name in a template literal, with the level as a number.
function run() {
  const level = 192;
  return crypto.generateKeyPairSync(`slh-dsa-shake-${level}s`);
}

module.exports = { run };
