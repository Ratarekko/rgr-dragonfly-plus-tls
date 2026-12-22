// Топологія Dragonfly+: група — це leaf і spine, глобальні канали з'єднують spine різних груп

function buildDragonflyPlus({ groups, spinesPerGroup, leavesPerGroup, hostsPerLeaf, basePort }) {
    const nodes = {};
    const links = [];
    let port = basePort;
    const add = (id, info) => { nodes[id] = { ...info, port: port++ }; };

    let hostIndex = 0;
    for (let g = 1; g <= groups; g++) {
        for (let s = 1; s <= spinesPerGroup; s++) add(`S${g}${s}`, { role: 'spine', group: g, index: s });
        for (let l = 1; l <= leavesPerGroup; l++) {
            const leaf = `L${g}${l}`;
            add(leaf, { role: 'leaf', group: g, index: l });
            for (let s = 1; s <= spinesPerGroup; s++) links.push([leaf, `S${g}${s}`, 'local']);
            for (let h = 0; h < hostsPerLeaf; h++) {
                const host = String.fromCharCode(65 + hostIndex); // A, B, C, ...
                add(host, { role: 'host', group: g, leaf, index: hostIndex++ });
                links.push([leaf, host, 'host']);
            }
        }
    }
    for (let s = 1; s <= spinesPerGroup; s++) {
        for (let g1 = 1; g1 <= groups; g1++) {
            for (let g2 = g1 + 1; g2 <= groups; g2++) links.push([`S${g1}${s}`, `S${g2}${s}`, 'global']);
        }
    }
    const hosts = Object.keys(nodes).filter((id) => nodes[id].role === 'host');
    return { nodes, links, hosts, spinesPerGroup, groups };
}

const neighbors = (topo, id) => topo.links.filter((l) => l[0] === id || l[1] === id).map((l) => (l[0] === id ? l[1] : l[0]));
const linkKind = (topo, a, b) => (topo.links.find((l) => (l[0] === a && l[1] === b) || (l[0] === b && l[1] === a)) || [])[2];

// Номер spine за хешем пари хостів: пакети однієї пари завжди йдуть одним шляхом
const planeOf = (topo, src, dst) => ((topo.nodes[src].index + topo.nodes[dst].index) % topo.spinesPerGroup) + 1;

// Наступний перехід для пакета src→dst на вузлі at (мінімальна маршрутизація Dragonfly+)
function nextHop(topo, at, src, dst) {
    const here = topo.nodes[at];
    const target = topo.nodes[dst];
    if (!here || !target || target.role !== 'host' || at === dst) return null;
    if (here.role === 'host') return here.leaf;                         // хост → свій leaf
    if (here.role === 'leaf') {
        if (target.leaf === at) return dst;                             // хост під цим leaf
        return `S${here.group}${planeOf(topo, src, dst)}`;              // вгору на spine
    }
    if (target.group === here.group) return target.leaf;                // spine → leaf своєї групи
    return `S${target.group}${here.index}`;                             // глобальний канал у групу отримувача
}

function path(topo, src, dst) {
    const result = [src];
    for (let at = src; at !== dst;) {
        at = nextHop(topo, at, src, dst);
        if (!at || result.length > 8) return null;
        result.push(at);
    }
    return result;
}

// Дерево бродкасту: сусіди, яким вузол at передає копію пакета від хоста src
function broadcastHops(topo, at, src) {
    const here = topo.nodes[at];
    const from = topo.nodes[src];
    const plane = (from.index % topo.spinesPerGroup) + 1;
    const ids = (role, test) => Object.keys(topo.nodes).filter((id) => topo.nodes[id].role === role && test(topo.nodes[id], id));
    if (here.role === 'host') return at === src ? [here.leaf] : [];
    if (here.role === 'leaf') {
        const hosts = ids('host', (h, id) => h.leaf === at && id !== src);
        return at === from.leaf ? [...hosts, `S${here.group}${plane}`] : hosts;
    }
    if (here.index !== plane) return [];                                                   // spine іншої площини не бере участі
    const leaves = ids('leaf', (l, id) => l.group === here.group && id !== from.leaf);     // вниз у своїй групі
    const spines = here.group === from.group ? ids('spine', (s) => s.group !== here.group && s.index === plane) : [];
    return [...leaves, ...spines];                                                         // глобальні канали — лише з групи джерела
}

// Усі канали дерева бродкасту [звідки, куди] в порядку обходу
function broadcastTree(topo, src) {
    const edges = [];
    for (const queue = [src]; queue.length;) {
        const at = queue.shift();
        for (const hop of broadcastHops(topo, at, src)) {
            edges.push([at, hop]);
            queue.push(hop);
        }
    }
    return edges;
}

// Скільки передач потрібно, щоб надіслати кожному хосту окреме повідомлення
const unicastHops = (topo, src) => topo.hosts.filter((h) => h !== src).reduce((sum, h) => sum + path(topo, src, h).length - 1, 0);

// Дерево бродкасту рядком: «A→L11, L11→S11, S11→L12+S21+S31, …»
function formatTree(topo, src) {
    const children = new Map();
    for (const [at, hop] of broadcastTree(topo, src)) children.set(at, [...(children.get(at) || []), hop]);
    return [...children].map(([at, hops]) => `${at}→${hops.join('+')}`).join(', ');
}

// Таблиця маршрутів вузла: для хоста — повні шляхи, для комутатора — наступний перехід до кожного хоста
function routeTable(topo, at) {
    const node = topo.nodes[at];
    return topo.hosts.filter((dst) => dst !== at).map((dst) => {
        if (node.role === 'host') {
            const p = path(topo, at, dst);
            return { 'до': dst, 'наступний': p[1], 'переходів': p.length - 1, 'шлях': p.join(' → ') };
        }
        if (node.role === 'leaf' && topo.nodes[dst].leaf !== at) {
            const spines = Array.from({ length: topo.spinesPerGroup }, (_, i) => `S${node.group}${i + 1}`);
            return { 'до': dst, 'наступний': spines.join(' або '), 'правило': 'вгору, spine за хешем пари (src, dst)' };
        }
        const hop = nextHop(topo, at, topo.hosts.find((h) => h !== dst), dst);
        const rule = node.role === 'leaf' ? 'хост під цим leaf'
            : topo.nodes[dst].group === node.group ? 'вниз на leaf своєї групи' : 'глобальний канал у групу отримувача';
        return { 'до': dst, 'наступний': hop, 'правило': rule };
    });
}

module.exports = { buildDragonflyPlus, neighbors, linkKind, planeOf, nextHop, path, broadcastHops, broadcastTree, unicastHops, formatTree, routeTable };
