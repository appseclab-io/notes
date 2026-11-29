const jwt = require('jsonwebtoken');

// 06. A token signed with PS256, the PSS variant, through the same library
function issueApiToken(privateKeyPem, client) {
  return jwt.sign({ sub: client }, privateKeyPem, { algorithm: 'PS256', expiresIn: '1h' });
}

module.exports = { issueApiToken };
