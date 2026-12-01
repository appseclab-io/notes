const tls = require('node:tls');

// A TLS client that offers one key exchange group. The group is in a context made first.
function run({ port, ca }) {
  const secureContext = tls.createSecureContext({ ca, ecdhCurve: 'SecP384r1MLKEM1024' });
  return tls.connect({ host: '127.0.0.1', port, servername: 'localhost', secureContext });
}

module.exports = { run };
