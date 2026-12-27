const crypto = require('./lib/crypto.js');

// Make an SLH-DSA key pair. The module re-exported by a file of the project. The name in a template literal, with the level as a number.
function run() {
  const level = 256;
  return crypto.generateKeyPairSync(`slh-dsa-shake-${level}f`);
}

module.exports = { run };
