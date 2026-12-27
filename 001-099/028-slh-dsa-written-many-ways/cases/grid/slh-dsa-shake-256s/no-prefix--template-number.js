const crypto = require('crypto');

// Make an SLH-DSA key pair. require('crypto'), without the node: prefix. The name in a template literal, with the level as a number.
function run() {
  const level = 256;
  return crypto.generateKeyPairSync(`slh-dsa-shake-${level}s`);
}

module.exports = { run };
