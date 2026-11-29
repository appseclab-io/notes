const fs = require('node:fs');
const https = require('node:https');

// 29. An HTTPS server with the defaults. The RSA is in the certificate, a file
function startServer(keyPath, certificatePath) {
  const server = https.createServer(
    { key: fs.readFileSync(keyPath), cert: fs.readFileSync(certificatePath) },
    (request, response) => response.end('ok'),
  );
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

module.exports = { startServer };
