// Make an ML-KEM key pair. require inside the function. The name in a template literal, with the level as a number.
function run() {
  const crypto = require('node:crypto');
  const level = 1024;
  return crypto.generateKeyPairSync(`ml-kem-${level}`);
}

module.exports = { run };
