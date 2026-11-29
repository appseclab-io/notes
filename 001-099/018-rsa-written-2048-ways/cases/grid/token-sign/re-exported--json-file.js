const jwt = require('./lib/jwt.js');
const settings = require('./settings.json');

// Sign a token with RS256, through jsonwebtoken. The module re-exported by a file of the project. The name from a JSON file of the project.
function run({ privateKeyPem }) {
  return jwt.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
