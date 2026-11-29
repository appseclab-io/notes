// Sign with RSA through WebCrypto: RSA-PSS. The global crypto, with no import. The name in a variable set on another line.
function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return crypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
