const crypto = require('node:crypto');

// 01. A signature with createSign: PKCS #1 v1.5 padding and SHA-256
function signInvoice(privateKey, invoice) {
  const signer = crypto.createSign('RSA-SHA256');
  signer.update(invoice);
  return signer.sign(privateKey);
}

module.exports = { signInvoice };
