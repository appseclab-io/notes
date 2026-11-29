// Make an RSA key pair of 3,072 bits. require inside the function. The name in a variable set on another line.
function run() {
  const crypto = require('node:crypto');
  let type;
  type = 'rsa';
  return crypto.generateKeyPairSync(type, { modulusLength: 3072 });
}

module.exports = { run };
