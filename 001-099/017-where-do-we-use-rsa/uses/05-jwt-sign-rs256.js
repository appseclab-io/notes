const jwt = require('jsonwebtoken');

// 05. A session token signed with RS256, through a library
function issueToken(privateKeyPem, user) {
  return jwt.sign({ sub: user }, privateKeyPem, { algorithm: 'RS256', expiresIn: '15m' });
}

module.exports = { issueToken };
