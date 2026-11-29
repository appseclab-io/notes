// Sign a token with RS256, through jsonwebtoken. require inside the function. The name in a template literal with a constant inside.
function run({ privateKeyPem }) {
  const jwt = require('jsonwebtoken');
  const bits = 256;
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}

module.exports = { run };
