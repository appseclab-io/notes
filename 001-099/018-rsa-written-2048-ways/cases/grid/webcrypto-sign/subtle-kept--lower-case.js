const subtle = crypto.subtle;

// Sign with RSA through WebCrypto: RSA-PSS. subtle of the global kept in a constant. The name in lower case.
function run({ signingKey, data }) {
  return subtle.sign({ name: 'rsa-pss', saltLength: 32 }, signingKey, data);
}

module.exports = { run };
