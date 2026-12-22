// Один вузол мережі як окремий процес: node node-process.js <вузол>
// Самостійно — з власною консоллю; якщо запущено з network.js або demo.js — керується через IPC
const readline = require('readline');
const df = require('./lib/dragonfly');
const { topology, createNode, printTopology } = require('./lib/bootstrap');
const attacks = require('./lib/attacks');

const id = process.argv[2];
const info = topology.nodes[id];
const managed = Boolean(process.send);
const isHost = info?.role === 'host';

if (!info) {
    console.error(`Вкажіть вузол: node node-process.js F (${Object.keys(topology.nodes).join(', ')})`);
    process.exit(1);
}

const toParent = (message) => process.connected && process.send(message);
const logger = managed ? (...args) => toParent({ log: args.join(' ') }) : printAbovePrompt;
let node;
let rl;

// вхідні повідомлення не псують рядок, який набирають
function printAbovePrompt(...args) {
    if (!rl || !process.stdout.isTTY) return console.log(...args);
    readline.cursorTo(process.stdout, 0);
    readline.clearLine(process.stdout, 0);
    console.log(...args);
    rl.prompt(true);
}

// Дії вузла: викликаються через IPC або з консолі
const actions = {
    links: () => [...node.links.keys()],
    linkStats: () => node.linkStats(),
    setVerbose: (on) => { node.verbose = on; },
    tap: (mode) => attacks.tap(node, mode),
};
if (isHost) {
    Object.assign(actions, {
        sessions: () => [...node.sessions.keys()],
        forget: (peers) => peers.forEach((peer) => node.forget(peer)),
        connect: async (peer) => { await node.connect(peer); },
        handshake: async (peer) => { node.forget(peer); await node.connect(peer); },   // завжди нове
        sendChat: (peer, text) => node.sendChat(peer, text),
        sendFile: (peer, file) => node.sendFile(peer, file),
        sendPersonal: (messages) => node.sendPersonal(messages),
        shareGroupKey: (peers) => node.shareGroupKey(peers),
        sendBroadcast: (text) => node.sendBroadcast(text),
        impersonate: (on) => attacks.impersonate(node, on),
    });
}

function serveIpc() {
    for (const event of ['a2a', 'broadcast']) node.on(event, (data) => toParent({ event, data }));
    process.on('message', async ({ seq, action, args }) => {
        try {
            toParent({ seq, result: await actions[action](...args) });
        } catch (e) {
            toParent({ seq, error: e.message });
        }
    });
    process.on('disconnect', () => process.exit(0));
}

const HELP = `
Команди вузла ${id}:
  hs Y              нове рукостискання з хостом Y (${id} — клієнт, Y — сервер)
  send Y текст      повідомлення чату захищеним каналом
  file Y шлях       передати файл
  bcast текст       бродкаст усім хостам
  path Y            маршрут до хоста Y
  routes, stats, topology, quiet, verbose, help, exit`;

async function run(line) {
    const [command, peer, ...rest] = line.trim().split(/\s+/);
    if (!command) return;
    if (command === 'help') return console.log(HELP);
    if (command === 'exit') process.exit(0);
    if (command === 'topology') return printTopology();
    if (command === 'routes') return console.table(df.routeTable(topology, id));
    if (command === 'stats') return console.table(node.linkStats());
    if (command === 'quiet' || command === 'verbose') return actions.setVerbose(command === 'verbose');
    if (!isHost) return console.log(`${id} — комутатор: лише пересилає пакети (доступно: routes, stats, topology, exit)`);
    switch (command) {
        case 'hs': return actions.handshake(peer);
        case 'send': return actions.sendChat(peer, rest.join(' '));
        case 'file': return actions.sendFile(peer, rest.join(' '));
        case 'path': return console.log((df.path(topology, id, peer) || ['маршруту немає']).join(' → '));
        case 'bcast':
            await node.shareGroupKey(topology.hosts.filter((h) => h !== id));
            return node.sendBroadcast([peer, ...rest].filter(Boolean).join(' ') || 'оголошення для всіх');
        default: return console.log('Невідома команда. help — список команд');
    }
}

function serveConsole() {
    rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: `${id}> ` });
    rl.prompt();
    rl.on('line', (line) => {
        run(line).catch((e) => console.log(`\x1b[31mпомилка: ${e.message}\x1b[0m`)).finally(() => rl.prompt());
    });
}

(async () => {
    node = createNode(id, { verbose: isHost && process.env.RGR_QUIET !== '1', logger });
    await node.start();
    if (managed) {
        serveIpc();
        return toParent({ started: true });
    }
    console.log(`${isHost ? 'Хост' : 'Комутатор'} ${id}: окремий процес PID ${process.pid}, порт ${info.port}, сусіди ${node.neighborsCfg.join(', ')}. help — список команд`);
    serveConsole();
})().catch((e) => {
    if (managed) toParent({ failed: e.message });
    else console.error(`\x1b[31mвузол ${id} не запущено: ${e.message}\x1b[0m`);
    setTimeout(() => process.exit(1), 100);
});
