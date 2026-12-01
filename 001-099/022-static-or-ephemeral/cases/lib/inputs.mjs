export const messages = Array.from({ length: 8 }, (_, index) => new TextEncoder().encode(`message ${index}`));

export const peers = [];
for (let index = 0; index < 8; index++) {
  const { publicKey } = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']);
  peers.push(publicKey);
}
