async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function makeUser(keyBytes) {
  const key = await crypto.subtle.importKey('pkcs8', keyBytes, { name: 'X25519' }, true, ['deriveBits']);
  return (peer) => agree(key, peer);
}

export async function main(messages, supply) {
  for (const peer of messages) {
    const useKey = await makeUser(supply());
    await useKey(peer);
  }
}
