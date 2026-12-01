const crypto = require('./lib/crypto.js');

// Make an ML-KEM key pair. The module re-exported by a file of the project. The name in a template literal, with the level as a number.
function run() {
  const level = 1024;
  return crypto.generateKeyPairSync(`ml-kem-${level}`);
}

module.exports = { run };
