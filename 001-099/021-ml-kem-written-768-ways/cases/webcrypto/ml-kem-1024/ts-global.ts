// Make an ML-KEM key pair through WebCrypto. TypeScript, the global. The control: the name written in the call.
export function run() {
  return crypto.subtle.generateKey({ name: 'ML-KEM-1024' }, false, ['encapsulateBits', 'decapsulateBits']);
}
