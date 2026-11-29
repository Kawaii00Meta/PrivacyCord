import sodium from 'libsodium-wrappers';
await sodium.ready;

export async function deriveWrapKey(passphrase, salt) {
  return sodium.crypto_pwhash(
    32, passphrase, salt,
    sodium.crypto_pwhash_OPSLIMIT_MODERATE,
    sodium.crypto_pwhash_MEMLIMIT_MODERATE,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );
}

export function wrap(secret, wrapKey) {
  const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const ct = sodium.crypto_secretbox_easy(secret, nonce, wrapKey);
  const out = new Uint8Array(nonce.length + ct.length);
  out.set(nonce, 0); out.set(ct, nonce.length);
  return out;
}

export function unwrap(blob, wrapKey) {
  const n = sodium.crypto_secretbox_NONCEBYTES;
  const nonce = blob.slice(0, n), ct = blob.slice(n);
  return sodium.crypto_secretbox_open_easy(ct, nonce, wrapKey);
}

export function newIdentity() {
  const kx = sodium.crypto_box_keypair();   // X25519 for sealed boxes
  const sg = sodium.crypto_sign_keypair();  // ed25519 for auth
  return { kx, sg };
}

export function sealForUser(symmetricKey, recipientPub) {
  return sodium.crypto_box_seal(symmetricKey, recipientPub);
}

export function openSealed(sealedBlob, myPub, mySec) {
  return sodium.crypto_box_seal_open(sealedBlob, myPub, mySec);
}

export function newChannelKey() {
  return sodium.randombytes_buf(sodium.crypto_secretbox_KEYBYTES);
}

export function encMsg(plaintext, channelKey) {
  const nonce = sodium.randombytes_buf(sodium.crypto_secretbox_NONCEBYTES);
  const ct = sodium.crypto_secretbox_easy(
    sodium.from_string(plaintext), nonce, channelKey
  );
  return { nonce, ct };
}

export function decMsg(nonce, ct, channelKey) {
  const pt = sodium.crypto_secretbox_open_easy(ct, nonce, channelKey);
  return sodium.to_string(pt);
}

export const b64 = (u8) => sodium.to_base64(u8, sodium.base64_variants.ORIGINAL);
export const unb64 = (s) => sodium.from_base64(s, sodium.base64_variants.ORIGINAL);
export { sodium };
