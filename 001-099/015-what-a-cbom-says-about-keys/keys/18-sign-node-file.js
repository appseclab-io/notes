const crypto = require('node:crypto');
const fs = require('node:fs');

// 18. Node's own signature, with a key object made from a PEM file
const privateKey = crypto.createPrivateKey(fs.readFileSync('/etc/app/sign.pem'));

function sign(data) {
  return crypto.sign('sha256', data, privateKey);
}

module.exports = { sign };
