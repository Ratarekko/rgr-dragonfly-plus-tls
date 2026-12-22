const EventEmitter = require('events');
const path = require('path');
const { fork } = require('child_process');

const ROOT = path.join(__dirname, '..');

// Вузол в окремому процесі: дії викликаються через IPC, журнал і події надходять назад
class RemoteNode extends EventEmitter {
    #seq = 0;
    #calls = new Map();   // seq -> { resolve, reject }

    constructor(id, { role, env } = {}) {
        super();
        this.id = id;
        this.role = role;
        this.muted = false;
        this.child = fork(path.join(ROOT, 'node-process.js'), [id], { cwd: ROOT, env: { ...process.env, ...env } });
        this.pid = this.child.pid;
        this.started = new Promise((resolve, reject) => {
            this.child.on('message', (m) => {
                if (m.started) resolve();
                if (m.failed) reject(new Error(`вузол ${id}: ${m.failed}`));
                if (m.log !== undefined && !this.muted) console.log(m.log);
                if (m.event) this.emit(m.event, { at: id, ...m.data });
                if (m.seq) this.#settle(m);
            });
            this.child.once('exit', (code) => {
                const error = new Error(`процес вузла ${id} завершився (код ${code})`);
                reject(error);
                this.#calls.forEach((call) => call.reject(error));
                this.#calls.clear();
            });
        });
    }

    #settle({ seq, result, error }) {
        const call = this.#calls.get(seq);
        this.#calls.delete(seq);
        if (error) call.reject(new Error(error));
        else call.resolve(result);
    }

    call(action, ...args) {
        return new Promise((resolve, reject) => {
            if (!this.child.connected) return reject(new Error(`процес вузла ${this.id} не працює`));
            const seq = ++this.#seq;
            this.#calls.set(seq, { resolve, reject });
            this.child.send({ seq, action, args });
        });
    }

    stop() {
        if (this.child.connected) this.child.disconnect();
    }
}

module.exports = { RemoteNode, ROOT };
