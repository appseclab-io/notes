const jwt = require('jsonwebtoken');
const settings = require('./settings.js');

const { sign } = jwt;

// Sign a token with RS256, through jsonwebtoken. The function taken by name on a later line. The name from another file of the project.
function run({ privateKeyPem }) {
  return sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
