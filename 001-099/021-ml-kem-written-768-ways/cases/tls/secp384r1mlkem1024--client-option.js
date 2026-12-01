const tls = require('node:tls');

// A TLS client that offers one key exchange group. The group is written in the options.
function run({ port, ca }) {
  return tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca, ecdhCurve: 'SecP384r1MLKEM1024' });
}

module.exports = { run };
