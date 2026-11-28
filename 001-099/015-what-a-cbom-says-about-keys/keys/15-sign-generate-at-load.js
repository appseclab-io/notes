const crypto = require('node:crypto');
const jwt = require('jsonwebtoken');

// 15. A signing key pair made when the module loads: uses 3 and 6 of note 011
const signing = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

function token(user) {
  return jwt.sign({ sub: user.id }, signing.privateKey, { algorithm: 'RS256' });
}

module.exports = { token };
