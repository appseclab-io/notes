// Sign a token with RS256, through jsonwebtoken. require inside the function. The name in a property of a frozen object.
const settings = Object.freeze({ tokenAlgorithm: 'RS256' });

function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
