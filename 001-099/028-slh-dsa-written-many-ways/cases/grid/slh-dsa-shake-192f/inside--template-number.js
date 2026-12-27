// Make an SLH-DSA key pair. require inside the function. The name in a template literal, with the level as a number.
function run() {
  const crypto = require('node:crypto');
  const level = 192;
  return crypto.generateKeyPairSync(`slh-dsa-shake-${level}f`);
}

module.exports = { run };
