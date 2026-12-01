const tls = require('node:tls');

// A TLS server that accepts one key exchange group. The group is written in the options.
function run({ key, cert }) {
  return tls.createServer({ key, cert, ecdhCurve: 'SecP384r1MLKEM1024' });
}

module.exports = { run };
