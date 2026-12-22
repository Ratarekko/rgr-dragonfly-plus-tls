const fs = require('fs');
const path = require('path');
const { fork } = require('child_process');
const df = require('./dragonfly');
const topology = require('./topology');
const { NetNode } = require('./net-node');
const { Host } = require('./host');
const { RemoteNode, ROOT } = require('./remote-node');

const caUrl = `http://localhost:${topology.ca.port}`;

async function caAvailable() {
    try {
        return (await fetch(`${caUrl}/root`)).ok;
    } catch {
        return false;
    }
}

// CA-сервер окремим процесом
function startCaProcess(env) {
    const child = fork(path.join(ROOT, 'ca', 'ca-server.js'), [], { cwd: ROOT, env: { ...process.env, ...env } });
    return new Promise((resolve, reject) => {
        child.once('message', () => resolve(child));
        child.once('exit', () => reject(new Error('CA-сервер не запущено')));
    });
}

// Вузол у поточному процесі (node-process.js)
function createNode(id, options) {
    if (topology.nodes[id].role !== 'host') return new NetNode({ id, topology, ...options });
    const dataDir = process.env.RGR_CA_DATA || path.join(ROOT, 'ca', 'data');
    let rootCertPem;
    let enroll;
    try {
        rootCertPem = fs.readFileSync(path.join(dataDir, 'root-cert.pem'), 'utf8');
        enroll = JSON.parse(fs.readFileSync(path.join(dataDir, 'enroll.json'), 'utf8'));
    } catch {
        throw new Error('немає кореневого сертифіката — спершу запустіть CA: npm run ca');
    }
    return new Host({ id, topology, rootCertPem, enrollToken: enroll[id], caUrl, ...options });
}

// Мережа: кожен вузол — окремий процес; without — вузли, які запускають в інших терміналах
async function startNetwork({ without = [], env, timeoutMs = 20000 } = {}) {
    const started = Date.now();
    const nodes = {};
    for (const [id, { role }] of Object.entries(topology.nodes)) {
        if (!without.includes(id)) nodes[id] = new RemoteNode(id, { role, env });
    }
    const all = Object.values(nodes);
    await Promise.all(all.map((n) => n.started));
    const linksReady = async (n) => {
        const links = await n.call('links');
        return df.neighbors(topology, n.id).every((peer) => without.includes(peer) || links.includes(peer));
    };
    while (!(await Promise.all(all.map(linksReady))).every(Boolean)) {
        if (Date.now() - started > timeoutMs) throw new Error('не всі канали піднялися');
        await new Promise((r) => setTimeout(r, 50));
    }
    return { nodes, hosts: all.filter((n) => n.role === 'host'), ms: Date.now() - started };
}

function printTopology(log = console.log) {
    const { params, nodes, links } = topology;
    const byRole = (role, g) => Object.keys(nodes).filter((id) => nodes[id].role === role && nodes[id].group === g);
    log(`Топологія Dragonfly+: ${params.groups} групи × (${params.spinesPerGroup} spine + ${params.leavesPerGroup} leaf), ${params.hostsPerLeaf} хост на leaf`);
    for (let g = 1; g <= params.groups; g++) {
        const hosts = byRole('host', g).map((h) => `${h}@${nodes[h].leaf}`);
        log(`  група ${g}: spine ${byRole('spine', g).join(', ')}; leaf ${byRole('leaf', g).join(', ')}; хости ${hosts.join(', ')}`);
    }
    log(`  локальні канали (leaf–spine у групі): ${links.filter((l) => l[2] === 'local').length}`);
    log(`  глобальні канали (spine–spine між групами, кожна група з кожною):`);
    log(`    ${links.filter((l) => l[2] === 'global').map(([a, b]) => `${a}–${b}`).join(', ')}`);
    log(`Радіоканал: кадр ≤ ${topology.radio.mtu} Б корисного навантаження`);
}

// Навантаження на канали (обидва напрямки разом)
async function linkLoad(nodes) {
    const load = new Map();
    for (const stats of await Promise.all(Object.values(nodes).map((n) => n.call('linkStats')))) {
        for (const s of stats) {
            const key = s.link.split('–').sort().join('–');
            const entry = load.get(key) || { link: key, kind: s.kind, packets: 0, frames: 0, bytes: 0 };
            entry.packets += s.packets;
            entry.frames += s.frames;
            entry.bytes += s.bytes;
            load.set(key, entry);
        }
    }
    return [...load.values()];
}

function diffLoad(before, after) {
    const prev = new Map(before.map((e) => [e.link, e]));
    return after.map((e) => {
        const p = prev.get(e.link) || { packets: 0, frames: 0, bytes: 0 };
        return { link: e.link, kind: e.kind, packets: e.packets - p.packets, frames: e.frames - p.frames, bytes: e.bytes - p.bytes };
    });
}

function summarizeLoad(load) {
    const names = { host: 'хост–leaf', local: 'leaf–spine', global: 'spine–spine (глобальні)' };
    return Object.entries(names).map(([kind, name]) => {
        const items = load.filter((e) => e.kind === kind);
        return { 'тип каналу': name, 'каналів': items.length, 'пакетів': items.reduce((s, e) => s + e.packets, 0), 'кадрів': items.reduce((s, e) => s + e.frames, 0), 'байт': items.reduce((s, e) => s + e.bytes, 0) };
    });
}

module.exports = { topology, caUrl, caAvailable, startCaProcess, createNode, startNetwork, printTopology, linkLoad, diffLoad, summarizeLoad };
