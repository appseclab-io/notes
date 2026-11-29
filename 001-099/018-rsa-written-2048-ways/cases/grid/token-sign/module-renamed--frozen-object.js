const tokens = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The name in a property of a frozen object.
const settings = Object.freeze({ tokenAlgorithm: 'RS256' });

function run({ privateKeyPem }) {
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
