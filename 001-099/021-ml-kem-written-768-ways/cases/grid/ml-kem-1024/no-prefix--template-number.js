const crypto = require('crypto');

// Make an ML-KEM key pair. require('crypto'), without the node: prefix. The name in a template literal, with the level as a number.
function run() {
  const level = 1024;
  return crypto.generateKeyPairSync(`ml-kem-${level}`);
}

module.exports = { run };
