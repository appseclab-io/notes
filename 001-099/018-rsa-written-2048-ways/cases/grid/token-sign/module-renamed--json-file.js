const tokens = require('jsonwebtoken');
const settings = require('./settings.json');

// Sign a token with RS256, through jsonwebtoken. The module under another name. The name from a JSON file of the project.
function run({ privateKeyPem }) {
  return tokens.sign({ sub: 'user-1' }, privateKeyPem, { algorithm: settings.tokenAlgorithm });
}

module.exports = { run };
