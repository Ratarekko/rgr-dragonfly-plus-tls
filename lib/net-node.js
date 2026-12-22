const EventEmitter = require('events');
const net = require('net');
const { Link } = require('./link');
const df = require('./dragonfly');

const BROADCAST = '*';   // адреса «усі хости»
const COLORS = { A: 31, B: 32, C: 33, D: 34, E: 35, F: 36 };

// Вузол мережі: канали із сусідами і пересилання пакетів (комутатор або основа хоста)
class NetNode extends EventEmitter {
    constructor({ id, topology, verbose = false, logger }) {
        super();
        this.id = id;
        this.topology = topology;
        this.info = topology.nodes[id];
        this.port = this.info.port;
        this.neighborsCfg = df.neighbors(topology, id);
        this.verbose = verbose;
        this.out = logger || console.log;
        this.links = new Map();   // сусід -> Link
        this.seq = 0;
        this.onForward = null;    // перегляд або зміна пакетів у demo.js
    }

    log(...args) { this.out(`\x1b[${COLORS[this.id] || 90}m[${this.id}]\x1b[0m`, ...args); }
    debug(...args) { if (this.verbose) this.log(...args); }

    async start() {
        this.tcpServer = net.createServer((socket) => this.#attach(socket));
        await new Promise((resolve, reject) => {
            this.tcpServer.once('error', (e) => reject(e.code === 'EADDRINUSE' ? new Error(`порт ${this.port} зайнятий — вузол ${this.id} уже запущено`) : e));
            this.tcpServer.listen(this.port, resolve);
        });
        // зʼєднання ініціює вузол з меншим id
        for (const peer of this.neighborsCfg) if (this.id < peer) this.#dial(peer);
    }

    #dial(peer) {
        const socket = net.connect(this.topology.nodes[peer].port, 'localhost');
        socket.once('error', () => setTimeout(() => !this.links.has(peer) && this.#dial(peer), 300));
        socket.once('connect', () => this.#attach(socket));
    }

    #attach(socket) {
        const link = new Link(socket, this.topology.radio);
        link.on('packet', (packet) => {
            // помилка в одному пакеті не повинна зупиняти вузол
            try {
                if (packet.kind === 'hello') return this.#onHello(link, packet.id);
                if (!link.peer) return;
                if (packet.dst === this.id || (packet.dst === BROADCAST && this.info.role === 'host')) {
                    const result = this.deliver(packet);
                    if (result && result.catch) result.catch((e) => this.log(`помилка обробки пакета: ${e.message}`));
                } else {
                    this.#forward(packet, link.peer);
                }
            } catch (e) {
                this.log(`помилка обробки пакета: ${e.message}`);
            }
        });
        link.on('down', () => {
            if (link.peer && this.links.get(link.peer) === link) {
                this.links.delete(link.peer);
                this.log(`\x1b[31mканал з ${link.peer} розірвано\x1b[0m`);
                if (this.id < link.peer) this.#dial(link.peer);   // сусід міг перезапуститися
            }
        });
        link.send({ kind: 'hello', id: this.id });
    }

    #onHello(link, peerId) {
        if (link.peer) return;
        if (!this.neighborsCfg.includes(peerId)) {
            this.log(`відкинуто зʼєднання від ${peerId}: не сусід за топологією`);
            return link.close();
        }
        link.peer = peerId;
        this.links.set(peerId, link);
    }

    #forward(packet, from) {
        if (--packet.ttl <= 0) return this.log(`пакет ${packet.id} відкинуто: TTL вичерпано`);
        if (this.onForward) this.onForward(packet);
        if (packet.dst === BROADCAST) return this.#replicate(packet);
        const hop = df.nextHop(this.topology, this.id, packet.src, packet.dst);
        if (!hop || !this.links.has(hop)) return this.log(`немає маршруту до ${packet.dst}, пакет ${packet.id} відкинуто`);
        this.debug(`\x1b[2mпересилаю ${packet.kind} ${packet.src}→${packet.dst} (від ${from} до ${hop})\x1b[0m`);
        this.links.get(hop).send(packet);
    }

    // бродкаст: копія пакета кожному наступному вузлу дерева
    #replicate(packet) {
        for (const hop of df.broadcastHops(this.topology, this.id, packet.src)) {
            if (this.links.has(hop)) this.links.get(hop).send(packet);
            else this.log(`бродкаст ${packet.id}: немає каналу до ${hop}`);
        }
    }

    send(dst, kind, body) {
        const packet = { src: this.id, dst, id: `${this.id}-${++this.seq}`, ttl: 16, kind, body };
        if (dst === BROADCAST) {
            this.#replicate(packet);
            return packet;
        }
        const hop = df.nextHop(this.topology, this.id, this.id, dst);
        if (!hop || !this.links.has(hop)) throw new Error(`немає маршруту до ${dst}`);
        this.links.get(hop).send(packet);
        return packet;
    }

    // комутатор не є кінцевим вузлом
    deliver(packet) {
        this.log(`пакет ${packet.id} адресовано комутатору — відкинуто`);
    }

    linkStats() {
        return [...this.links].map(([peer, l]) => ({
            link: `${this.id}–${peer}`,
            kind: df.linkKind(this.topology, this.id, peer),
            packets: l.stats.packetsOut,
            frames: l.stats.framesOut,
            bytes: l.stats.bytesOut,
        }));
    }
}

module.exports = { NetNode, BROADCAST };
