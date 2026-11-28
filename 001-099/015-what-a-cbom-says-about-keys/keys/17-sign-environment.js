const jwt = require('jsonwebtoken');

// 17. A signing key taken from an environment variable
function token(user) {
  return jwt.sign({ sub: user.id }, process.env.JWT_PRIVATE_KEY, { algorithm: 'RS256' });
}

module.exports = { token };
