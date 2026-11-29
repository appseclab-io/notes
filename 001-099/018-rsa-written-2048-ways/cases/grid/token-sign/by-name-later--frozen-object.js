const jwt = require('jsonwebtoken');

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. The function taken by name on a later line. The name in a property of a frozen object.
const settings = Object.freeze({ tokenAlgorithm: 'RS256' });

function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
