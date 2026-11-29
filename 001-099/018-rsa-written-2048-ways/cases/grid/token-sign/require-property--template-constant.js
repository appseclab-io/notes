const sign = require('jsonwebtoken').sign;

// Sign a token with RS256, through jsonwebtoken. The function as a property of the require call. The name in a template literal with a constant inside.
function run({ privateKeyPem }) {
  const bits = 256;
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: `RS${bits}` });
}

module.exports = { run };
