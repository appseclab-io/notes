const jwt = require('jsonwebtoken');

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. The function taken by name on a later line. The name in a template literal with a constant inside.
function run({ privateKeyPem }) {
  const bits = 256;
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}

module.exports = { run };
