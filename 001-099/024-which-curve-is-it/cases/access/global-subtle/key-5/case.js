async function run() {
  return globalThis.crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
}

module.exports = { run };
