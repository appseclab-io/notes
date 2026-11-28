const fs = require('node:fs');
const jwt = require('jsonwebtoken');

// 16. A signing key read from a PEM file when the module loads
const privateKey = fs.readFileSync('/etc/app/jwt.pem');

function token(user) {
  return jwt.sign({ sub: user.id }, privateKey, { algorithm: 'RS256' });
}

module.exports = { token };
