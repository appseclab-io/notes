const https = require('node:https');

// 31. An HTTPS client with the defaults. The server decides what RSA does
function fetchStatus(url, ca) {
  return new Promise((resolve, reject) => {
    https
      .get(url, { ca }, (response) => {
        response.resume();
        response.on('end', () => resolve(response.statusCode));
      })
      .on('error', reject);
  });
}

module.exports = { fetchStatus };
