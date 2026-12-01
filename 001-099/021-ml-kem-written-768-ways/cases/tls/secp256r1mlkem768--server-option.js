const tls = require('node:tls');

// A TLS server that accepts one key exchange group. The group is written in the options.
function run({ key, cert }) {
  return tls.createServer({ key, cert, ecdhCurve: 'SecP256r1MLKEM768' });
}

module.exports = { run };
