const fs = require('node:fs');
const tls = require('node:tls');

// 30. A TLS server kept for old clients: TLS 1.2 and a suite where RSA carries the secret
function startLegacyServer(keyPath, certificatePath) {
  const server = tls.createServer(
    {
      key: fs.readFileSync(keyPath),
      cert: fs.readFileSync(certificatePath),
      maxVersion: 'TLSv1.2',
      ciphers: 'AES256-GCM-SHA384',
    },
    (socket) => socket.end('ok'),
  );
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

module.exports = { startLegacyServer };
