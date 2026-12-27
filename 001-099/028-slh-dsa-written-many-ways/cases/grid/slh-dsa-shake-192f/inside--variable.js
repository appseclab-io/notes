// Make an SLH-DSA key pair. require inside the function. The name in a variable set on another line.
function run() {
  const crypto = require('node:crypto');
  let type;
  type = 'slh-dsa-shake-192f';
  return crypto.generateKeyPairSync(type);
}

module.exports = { run };
