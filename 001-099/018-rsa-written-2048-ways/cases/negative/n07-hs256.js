const jwt = require('jsonwebtoken');

// RS256 was dropped when the key server went away. The token is signed with a shared secret.
function run({ sharedSecret }) {
  return jwt.sign({ sub: 'user-1' }, sharedSecret, { algorithm: 'HS256' });
}

module.exports = { run };
