const readline = require('readline');
const df = require('./lib/dragonfly');
const { startCA } = require('./ca/ca-server');
const { allToAll } = require('./lib/all-to-all');
const { prepareBroadcast, broadcast } = require('./lib/broadcast');
const { topology, caUrl, caAvailable, createNetwork, startNetwork, printTopology, linkLoad, diffLoad, summarizeLoad } = require('./lib/bootstrap');

const HELP = `
Команди (X, Y — хости ${topology.hosts.join(', ')}; маршрути можна дивитися і для комутаторів, напр. S11 routes):
  X hs Y            нове рукостискання між X і Y (будь-яка пара хостів)
  X send Y текст    повідомлення чату захищеним каналом
  X file Y шлях     передати файл (напр. A file F sample.txt)
  a2a [текст]       обмін all-to-all: кожен хост надсилає повідомлення кожному (усі сеанси — з нуля)
  X bcast [текст]   бродкаст: одне повідомлення від X усім хостам деревом Dragonfly+
  bcast [текст]     бродкаст від кожного хоста (all-to-all broadcast)
  X routes          таблиця маршрутів вузла X
  X path Y          маршрут від хоста X до хоста Y
  topology          топологія Dragonfly+
  stats             навантаження на кожен канал (пакети, радіокадри, байти)
  quiet / verbose   менше / більше подробиць у журналі
  help, exit`;

(async () => {
    if (process.argv.includes('--with-ca')) await startCA();
    else if (!(await caAvailable())) {
        console.error(`CA-сервер недоступний (${caUrl}). Запустіть його: npm run ca  (або npm run all)`);
        process.exit(1);
    }

    printTopology();
    const { nodes, hosts } = createNetwork();
    const ms = await startNetwork(nodes);
    console.log(`\x1b[32mМережу з ${Object.keys(nodes).length} вузлів запущено за ${ms} мс. Введіть help для списку команд.\x1b[0m`);

    const node = (id) => {
        if (!nodes[id]) throw new Error(`невідомий вузол ${id}`);
        return nodes[id];
    };
    const host = (id) => {
        if (!node(id).connect) throw new Error(`${id} — комутатор; рукостискання і дані — лише між хостами ${topology.hosts.join(', ')}`);
        return nodes[id];
    };

    async function runBroadcast(sources, words) {
        const verbose = hosts.map((h) => h.verbose);
        hosts.forEach((h) => { h.verbose = false; });
        const { newHandshakes, newKeys } = await prepareBroadcast(hosts, sources);
        await new Promise((r) => setTimeout(r, 300)); // ключі доставлено, далі рахуємо лише сам бродкаст
        const before = linkLoad(nodes);
        const r = await broadcast(hosts, sources, { text: words.filter(Boolean).join(' ') || undefined });
        hosts.forEach((h, i) => { h.verbose = verbose[i]; });
        const used = diffLoad(before, linkLoad(nodes)).filter((e) => e.packets > 0);
        const unicast = sources.reduce((sum, s) => sum + hosts.reduce((n, h) => (h === s ? n : n + df.path(topology, s.id, h.id).length - 1), 0), 0);
        if (sources.length === 1) console.log(`дерево: ${df.formatTree(topology, sources[0].id)}`);
        console.log(`нових рукостискань ${newHandshakes}, роздано групових ключів ${newKeys}; доставлено ${r.delivered}/${r.expected} за ${r.ms} мс`);
        console.table(r.matrix);
        console.log(`передач пакетів каналами: ${used.reduce((sum, e) => sum + e.packets, 0)} (окремими повідомленнями кожному було б ${unicast})`);
        console.table(summarizeLoad(used));
    }

    async function run(line) {
        const [first, second, third, ...rest] = line.trim().split(/\s+/);
        if (!first) return;
        if (first === 'help') return console.log(HELP);
        if (first === 'exit') process.exit(0);
        if (first === 'topology') return printTopology();
        if (first === 'stats') {
            const load = linkLoad(nodes);
            console.table(['host', 'local', 'global'].flatMap((kind) => load.filter((e) => e.kind === kind)));
            return console.table(summarizeLoad(load));
        }
        if (first === 'quiet' || first === 'verbose') return hosts.forEach((h) => { h.verbose = first === 'verbose'; });
        if (first === 'a2a') {
            const before = linkLoad(nodes);
            const verbose = hosts.map((h) => h.verbose);
            hosts.forEach((h) => { h.verbose = false; h.sessions.clear(); }); // з нуля, щоб навантаження каналів було порівнянним
            const r = await allToAll(hosts, { text: [second, third, ...rest].filter(Boolean).join(' ') || undefined });
            hosts.forEach((h, i) => { h.verbose = verbose[i]; });
            console.log(`сеансів: ${r.pairs} (нових рукостискань ${r.newHandshakes}, ${r.handshakeMs} мс); повідомлень доставлено ${r.delivered}/${r.messages} за ${r.exchangeMs} мс`);
            console.table(r.matrix);
            if (r.errors.length) console.log(r.errors);
            const load = diffLoad(before, linkLoad(nodes));
            console.table(load.filter((e) => e.kind === 'global'));
            return console.table(summarizeLoad(load));
        }
        if (first === 'bcast') return runBroadcast(hosts, [second, third, ...rest]);
        switch (second) {
            case 'routes': return console.table(df.routeTable(topology, node(first).id));
            case 'path': host(first); host(third); return console.log(df.path(topology, first, third).join(' → '));
            case 'hs': // завжди нове рукостискання
                host(first).forget(third);
                host(third).forget(first);
                return nodes[first].connect(third);
            case 'send': return host(first).sendChat(third, rest.join(' '));
            case 'bcast': return runBroadcast([host(first)], [third, ...rest]);
            case 'file': return host(first).sendFile(third, rest.join(' '));
            default: console.log('Невідома команда. help — список команд');
        }
    }

    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, prompt: '> ' });
    rl.prompt();
    rl.on('line', (line) => {
        run(line).catch((e) => console.log(`\x1b[31mпомилка: ${e.message}\x1b[0m`)).finally(() => rl.prompt());
    });
})().catch((e) => { console.error(e); process.exit(1); });
