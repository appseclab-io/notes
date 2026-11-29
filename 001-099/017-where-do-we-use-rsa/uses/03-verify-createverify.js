const crypto = require('node:crypto');

// 03. Checking a signature with createVerify. Only the public key is here
function invoiceIsSigned(publicKey, invoice, signature) {
  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(invoice);
  return verifier.verify(publicKey, signature);
}

module.exports = { invoiceIsSigned };
