const EventEmitter = require('events');

// Канал між сусідами: пакет ділиться на кадри ≤ mtu байт і збирається на іншому боці
class Link extends EventEmitter {
    constructor(socket, { mtu }) {
        super();
        this.socket = socket;
        this.mtu = mtu;
        this.peer = null;
        this.buffer = Buffer.alloc(0);
        this.nextPacketId = 1;
        this.partial = new Map();   // packetId -> { n, parts[], count }
        this.stats = { packetsOut: 0, framesOut: 0, bytesOut: 0 };

        socket.setNoDelay(true);
        socket.on('data', (chunk) => this.#onData(chunk));
        socket.on('close', () => this.emit('down'));
        socket.on('error', () => {});
    }

    send(packet) {
        const data = Buffer.from(JSON.stringify(packet), 'utf8');
        const n = Math.max(1, Math.ceil(data.length / this.mtu));
        const p = this.nextPacketId++;
        for (let i = 0; i < n; i++) {
            const frame = Buffer.from(JSON.stringify({ p, i, n, d: data.subarray(i * this.mtu, (i + 1) * this.mtu).toString('base64') }), 'utf8');
            const header = Buffer.alloc(4);
            header.writeUInt32BE(frame.length);
            this.socket.write(Buffer.concat([header, frame]));
            this.stats.framesOut++;
            this.stats.bytesOut += frame.length + 4;
        }
        this.stats.packetsOut++;
        return n;
    }

    #onData(chunk) {
        this.buffer = Buffer.concat([this.buffer, chunk]);
        while (this.buffer.length >= 4) {
            const length = this.buffer.readUInt32BE(0);
            if (this.buffer.length < 4 + length) break;
            const raw = this.buffer.subarray(4, 4 + length);
            this.buffer = this.buffer.subarray(4 + length);
            try {
                this.#onFrame(JSON.parse(raw.toString('utf8')));
            } catch {
                // пошкоджений кадр відкидається
            }
        }
    }

    #onFrame({ p, i, n, d }) {
        let entry = this.partial.get(p);
        if (!entry) {
            entry = { n, parts: new Array(n), count: 0 };
            this.partial.set(p, entry);
        }
        if (!entry.parts[i]) {
            entry.parts[i] = Buffer.from(d, 'base64');
            entry.count++;
        }
        if (entry.count === entry.n) {
            this.partial.delete(p);
            this.emit('packet', JSON.parse(Buffer.concat(entry.parts).toString('utf8')));
        }
    }

    close() {
        this.socket.destroy();
    }
}

module.exports = { Link };
