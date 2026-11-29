const jwt = require('jsonwebtoken');

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. The function taken by name on a later line. The object under a name, inside the function.
function run({ privateKeyPem }) {
  const options = { algorithm: 'RS256' };
  return sign({ sub: 'user-1' }, privateKeyPem, options);
}

module.exports = { run };
