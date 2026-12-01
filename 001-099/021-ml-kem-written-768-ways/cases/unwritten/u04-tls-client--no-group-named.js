const tls = require('node:tls');

// A TLS client with the key exchange groups the runtime gives it.
function run({ port, ca }) {
  return tls.connect({ host: '127.0.0.1', port, servername: 'localhost', ca });
}

module.exports = { run };
