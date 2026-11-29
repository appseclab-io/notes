const jwt = require('jsonwebtoken');
const settings = require('./settings.js');

const signToken = jwt.sign;

// Sign a token with RS256, through jsonwebtoken. The function kept in a variable. The name from another file of the project.
function run({ privateKeyPem }) {
  return signToken({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
