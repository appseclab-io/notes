const jwt = require('jsonwebtoken');

// 07. Checking a token. RS256 is the only algorithm accepted
function readToken(publicKeyPem, token) {
  return jwt.verify(token, publicKeyPem, { algorithms: ['RS256'] });
}

module.exports = { readToken };
