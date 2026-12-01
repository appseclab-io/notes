async function agree(key, peer) {
  return crypto.subtle.deriveBits({ name: 'X25519', public: peer }, key, 256);
}

async function makeUser() {
  const key = (await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits'])).privateKey;
  return (peer) => agree(key, peer);
}

export async function main(messages) {
  for (const peer of messages) {
    const useKey = await makeUser();
    await useKey(peer);
  }
}
