// Запускає мережу: кожен вузол — окремий процес (node-process.js), тут лише консоль керування
const readline = require('readline');
const df = require('./lib/dragonfly');
const { allToAll } = require('./lib/all-to-all');
const { prepareBroadcast, broadcast } = require('./lib/broadcast');
const { topology, caUrl, caAvailable, startCaProcess, startNetwork, printTopology, linkLoad, diffLoad, summarizeLoad } = require('./lib/bootstrap');

const HELP = `
Команди (X, Y — хости ${topology.hosts.join(', ')}; маршрути можна дивитися і для комутаторів, напр. S11 routes):
  X hs Y            нове рукостискання: X — клієнт, Y — сервер (будь-яка пара хостів)
  X send Y текст    повідомлення чату захищеним каналом
  X file Y шлях     передати файл (напр. A file F sample.txt)
  a2a [текст]       обмін all-to-all: кожен хост надсилає повідомлення кожному (усі сеанси — з нуля)
  X bcast [текст]   бродкаст: одне повідомлення від X усім хостам деревом Dragonfly+
  bcast [текст]     бродкаст від кожного хоста (all-to-all broadcast)
  X routes          таблиця маршрутів вузла X
  X path Y          маршрут від хоста X до хоста Y
  nodes             процеси вузлів: роль, порт, PID
  topology          топологія Dragonfly+
  stats             навантаження на кожен канал (пакети, радіокадри, байти)
  quiet / verbose   менше / більше подробиць у журналі
  help, exit`;

// --without A,F: ці вузли запускають в окремих терміналах (node node-process.js A)
const withoutArg = process.argv.indexOf('--without');
const without = withoutArg < 0 ? [] : (process.argv[withoutArg + 1] || '').split(',').filter(Boolean);

(async () => {
    const unknown = without.filter((id) => !topology.nodes[id]);
    if (unknown.length) throw new Error(`невідомі вузли: ${unknown.join(', ')}`);
    if (process.argv.includes('--with-ca')) await startCaProcess();
    else if (!(await caAvailable())) throw new Error(`CA-сервер недоступний (${caUrl}). Запустіть його: npm run ca  (або npm run all)`);

    printTopology();
    const { nodes, hosts, ms } = await startNetwork({ without });
    console.log(`\x1b[32mМережу з ${Object.keys(nodes).length} вузлів запущено за ${ms} мс, кожен вузол — окремий процес. Введіть help для списку команд.\x1b[0m`);
    if (without.length) console.log(`В окремих терміналах запустіть: ${without.map((id) => ({ A: 'npm run client', F: 'npm run server' })[id] || `node node-process.js ${id}`).join(', ')}`);

    let verbose = true;
    const setVerbose = (on) => Promise.all(hosts.map((h) => h.call('setVerbose', on)));

    const host = (id) => {
        if (without.includes(id)) throw new Error(`${id} запущено в окремому терміналі — введіть команду там`);
        if (!nodes[id]) throw new Error(`невідомий вузол ${id}`);
        if (nodes[id].role !== 'host') throw new Error(`${id} — комутатор; рукостискання і дані — лише між хостами ${topology.hosts.join(', ')}`);
        return nodes[id];
    };

    // обміни між усіма хостами: без покрокового журналу
    async function quietly(action) {
        if (without.some((id) => topology.nodes[id].role === 'host')) throw new Error('для обміну між усіма хостами запустіть мережу без --without (npm run network)');
        await setVerbose(false);
        try {
            return await action();
        } finally {
            await setVerbose(verbose);
        }
    }

    async function runAllToAll(words) {
        await Promise.all(hosts.map((h) => h.call('forget', topology.hosts))); // з нуля, щоб навантаження каналів було порівнянним
        const before = await linkLoad(nodes);
        const r = await allToAll(hosts, { text: words.join(' ') || undefined });
        console.log(`сеансів: ${r.pairs} (нових рукостискань ${r.newHandshakes}, ${r.handshakeMs} мс); повідомлень доставлено ${r.delivered}/${r.expected} за ${r.ms} мс`);
        console.table(r.matrix);
        if (r.errors.length) console.log(r.errors);
        const load = diffLoad(before, await linkLoad(nodes));
        console.table(load.filter((e) => e.kind === 'global'));
        console.table(summarizeLoad(load));
    }

    async function runBroadcast(sources, words) {
        const { newHandshakes, newKeys } = await prepareBroadcast(hosts, sources);
        await new Promise((r) => setTimeout(r, 300)); // ключі доставлено, далі рахуємо лише сам бродкаст
        const before = await linkLoad(nodes);
        const r = await broadcast(hosts, sources, { text: words.join(' ') || undefined });
        const used = diffLoad(before, await linkLoad(nodes)).filter((e) => e.packets > 0);
        const unicast = sources.reduce((sum, s) => sum + df.unicastHops(topology, s.id), 0);
        if (sources.length === 1) console.log(`дерево: ${df.formatTree(topology, sources[0].id)}`);
        console.log(`нових рукостискань ${newHandshakes}, роздано групових ключів ${newKeys}; доставлено ${r.delivered}/${r.expected} за ${r.ms} мс`);
        console.table(r.matrix);
        console.log(`передач пакетів каналами: ${used.reduce((sum, e) => sum + e.packets, 0)} (окремими повідомленнями кожному було б ${unicast})`);
        console.table(summarizeLoad(used));
    }

    async function run(line) {
        const words = line.trim().split(/\s+/);
        const [first, second, third, ...rest] = words;
        switch (first) {
            case '': return;
            case 'help': return console.log(HELP);
            case 'exit': return process.exit(0);
            case 'topology': return printTopology();
            case 'nodes': return console.table(Object.values(nodes).map((n) => ({ 'вузол': n.id, 'роль': n.role, 'порт': topology.nodes[n.id].port, 'PID': n.pid })));
            case 'stats': {
                const load = await linkLoad(nodes);
                console.table(['host', 'local', 'global'].flatMap((kind) => load.filter((e) => e.kind === kind)));
                return console.table(summarizeLoad(load));
            }
            case 'quiet':
            case 'verbose':
                verbose = first === 'verbose';
                return setVerbose(verbose);
            case 'a2a': return quietly(() => runAllToAll(words.slice(1)));
            case 'bcast': return quietly(() => runBroadcast(hosts, words.slice(1)));
        }
        switch (second) {
            case 'routes':
                if (!topology.nodes[first]) throw new Error(`невідомий вузол ${first}`);
                return console.table(df.routeTable(topology, first));
            case 'path': {
                const route = topology.nodes[first]?.role === 'host' && df.path(topology, first, third);
                if (!route) throw new Error('вкажіть два хости, напр. B path E');
                return console.log(route.join(' → '));
            }
            case 'hs': return host(first).call('handshake', third);
            case 'send': return host(first).call('sendChat', third, rest.join(' '));
            case 'file': return host(first).call('sendFile', third, rest.join(' '));
            case 'bcast': {
                const source = host(first);
                return quietly(() => runBroadcast([source], words.slice(2)));
            }
            default: console.log('Невідома команда. help — список команд');
        }
    }

    // команди виконуються по черзі
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: '> ' });
    rl.prompt();
    let queue = Promise.resolve();
    rl.on('line', (line) => {
        queue = queue.then(() => run(line)).catch((e) => console.log(`\x1b[31mпомилка: ${e.message}\x1b[0m`)).finally(() => rl.prompt());
    });
})().catch((e) => { console.error(`\x1b[31m${e.message}\x1b[0m`); process.exit(1); });
