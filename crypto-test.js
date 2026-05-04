const nacl = require('tweetnacl');
nacl.util = require('tweetnacl-util');

// генерация ключей
const keyPair = nacl.box.keyPair();

const message = "Привет секретный мир";

const nonce = nacl.randomBytes(24);

// шифрование
const encrypted = nacl.box(
  nacl.util.decodeUTF8(message),
  nonce,
  keyPair.publicKey,
  keyPair.secretKey
);

console.log("Encrypted:", nacl.util.encodeBase64(encrypted));

// расшифровка
const decrypted = nacl.box.open(
  encrypted,
  nonce,
  keyPair.publicKey,
  keyPair.secretKey
);

console.log("Decrypted:", nacl.util.encodeUTF8(decrypted));