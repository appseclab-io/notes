// Sign with RSA through WebCrypto: RSA-PSS. globalThis.crypto. The name in a variable set on another line.
function run({ signingKey, data }) {
  let name;
  name = 'RSA-PSS';
  return globalThis.crypto.subtle.sign({ name: name, saltLength: 32 }, signingKey, data);
}

module.exports = { run };
