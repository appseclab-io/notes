// Sign a token with RS256, through jsonwebtoken. No name for the module: the require call used in place. The name in a variable set on another line.
function run({ privateKeyPem }) {
  let algorithm;
  algorithm = 'RS256';
  return require('jsonwebtoken').sign({ sub: 'user-1' }, privateKeyPem, { algorithm: algorithm });
}

module.exports = { run };
