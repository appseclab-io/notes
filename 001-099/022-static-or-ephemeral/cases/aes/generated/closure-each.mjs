async function seal(key, message) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, message);
}

async function makeUser() {
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
  return (message) => seal(key, message);
}

export async function main(messages) {
  for (const message of messages) {
    const useKey = await makeUser();
    await useKey(message);
  }
}
