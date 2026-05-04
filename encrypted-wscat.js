const WebSocket = require('ws');
const nacl = require('tweetnacl');
nacl.util = require('tweetnacl-util');

const socket = new WebSocket('ws://127.0.0.1:3000');

const keyPair = nacl.box.keyPair();

const myId = process.argv[2];
const targetId = process.argv[3];

let receiverPublicKey = null;

// буфер входящих сообщений
let inbox = [];

socket.on('open', () => {

    socket.send(JSON.stringify({
        type: "register",
        id: myId
    }));

    socket.send(JSON.stringify({
        type: "key",
        id: myId,
        key: nacl.util.encodeBase64(keyPair.publicKey)
    }));

    console.log("Connected as", myId);
});

socket.on('message', (msg) => {
    const data = JSON.parse(msg);

    // 🔑 получили ключ
    if (data.type === "key" && data.id === targetId) {
        receiverPublicKey = nacl.util.decodeBase64(data.key);
        console.log("🔑 Key received from", targetId);

        // обрабатываем очередь
        inbox.forEach(handleMessage);
        inbox = [];
    }

    // 💬 сообщение
    if (data.type === "message") {
        if (!receiverPublicKey) {
            inbox.push(data);
            return;
        }

        handleMessage(data);
    }
});

function handleMessage(data) {

    const encrypted = nacl.util.decodeBase64(data.data);
    const nonce = nacl.util.decodeBase64(data.nonce);

    const decrypted = nacl.box.open(
        encrypted,
        nonce,
        receiverPublicKey,
        keyPair.secretKey
    );

    if (decrypted) {
        console.log("📩:", nacl.util.encodeUTF8(decrypted));
    } else {
        console.log("❌ decrypt failed");
    }
}

// отправка
process.stdin.on('data', (input) => {

    const text = input.toString().trim();

    if (!receiverPublicKey) {
        console.log("⏳ waiting for key...");
        return;
    }

    const nonce = nacl.randomBytes(24);

    const encrypted = nacl.box(
        nacl.util.decodeUTF8(text),
        nonce,
        receiverPublicKey,
        keyPair.secretKey
    );

    socket.send(JSON.stringify({
        type: "message",
        to: targetId,
        data: nacl.util.encodeBase64(encrypted),
        nonce: nacl.util.encodeBase64(nonce)
    }));

    console.log("📤 sent encrypted");
});