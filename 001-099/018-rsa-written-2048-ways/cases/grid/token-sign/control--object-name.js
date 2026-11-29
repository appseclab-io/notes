const jwt = require('jsonwebtoken');

// Sign a token with RS256, through jsonwebtoken. The control: const jwt = require('jsonwebtoken'). The object under a name, inside the function.
function run({ privateKeyPem }) {
  const options = { algorithm: 'RS256' };
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, options);
}

module.exports = { run };
