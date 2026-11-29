const crypto = require('node:crypto');

// 25. A key pair that can only sign with PSS
function newPssKeys() {
  return crypto.generateKeyPairSync('rsa-pss', {
    modulusLength: 2048,
    hashAlgorithm: 'sha256',
    mgf1HashAlgorithm: 'sha256',
    saltLength: 32,
  });
}

module.exports = { newPssKeys };
