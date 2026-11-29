const crypto = require('node:crypto');

// 11. Checking who signed a certificate. The algorithm is written inside the certificate
function issuedBy(certificatePem, issuerPem) {
  const certificate = new crypto.X509Certificate(certificatePem);
  const issuer = new crypto.X509Certificate(issuerPem);
  return certificate.verify(issuer.publicKey);
}

module.exports = { issuedBy };
