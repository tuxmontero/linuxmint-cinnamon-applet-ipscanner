/*
 * Offline test for the applet's event handling.
 *
 * Cinnamon cannot run here, so the GObject imports are stubbed and the real
 * applet.js is loaded on top of them. The point is to drive _onEvent with
 * genuine NDJSON from scripts/ipscan.py and check the state machine, the
 * filters and the sort order.
 *
 *     node tests/applet-logic-test.js
 */

const fs = require("fs");
const path = require("path");
const vm = require("vm");

let failures = 0;
function check(name, actual, expected) {
    const a = JSON.stringify(actual), e = JSON.stringify(expected);
    if (a === e) {
        console.log("  ok   " + name);
    } else {
        failures++;
        console.log("  FAIL " + name + "\n         expected " + e + "\n         got      " + a);
    }
}

/* ---- Stubs ------------------------------------------------------- */

const noop = () => {};
function widget() {
    return new Proxy({}, {
        get: (t, k) => {
            if (k === "clutter_text") return widget();
            if (k in t) return t[k];
            return noop;
        },
        set: (t, k, v) => { t[k] = v; return true; }
    });
}

const imports = {
    ui: {
        applet: {
            TextIconApplet: { prototype: { _init: noop } },
            AppletPopupMenu: function () { return widget(); }
        },
        popupMenu: {
            PopupMenuManager: function () { return { addMenu: noop }; },
            PopupMenuSection: function () { return { actor: widget() }; },
            PopupIconMenuItem: function () { return { connect: noop }; }
        },
        settings: {
            AppletSettings: function () {
                return { bindProperty: noop, setValue: noop, finalize: noop };
            },
            BindingDirection: { IN: 1 }
        }
    },
    misc: { util: { spawnCommandLineAsyncIO: noop, spawnCommandLine: noop } },
    gi: {
        St: {
            BoxLayout: widget, Label: widget, Button: widget, Entry: widget,
            ScrollView: widget, Icon: widget, PolicyType: { NEVER: 0, AUTOMATIC: 1 },
            IconType: { SYMBOLIC: 0 }, Clipboard: { get_default: () => ({ set_text: noop }) },
            ClipboardType: { CLIPBOARD: 0 }
        },
        Clutter: { ActorAlign: { CENTER: 1 }, EVENT_STOP: true, EVENT_PROPAGATE: false },
        GLib: {
            build_filenamev: (p) => p.join("/"),
            shell_quote: (s) => "'" + s + "'",
            get_home_dir: () => "/home/test",
            PRIORITY_DEFAULT: 0
        },
        Gio: { Cancellable: function () {}, Subprocess: {}, DataInputStream: function () {},
               SubprocessFlags: { STDOUT_PIPE: 1, STDERR_SILENCE: 2 } },
        Pango: { EllipsizeMode: { END: 3 }, WrapMode: { WORD_CHAR: 2 } }
    },
    lang: { bind: (o, f) => f.bind(o) },
    mainloop: { timeout_add: () => 1, timeout_add_seconds: () => 1, source_remove: noop },
    gettext: { bindtextdomain: noop, dgettext: (d, s) => s, gettext: (s) => s },
    byteArray: { toString: (b) => Buffer.from(b).toString("utf8") }
};

const sandbox = {
    imports,
    global: { ui_scale: 1, logError: noop, logWarning: noop, stage: { set_key_focus: noop } },
    console
};
sandbox.globalThis = sandbox;

const source = fs.readFileSync(path.join(__dirname, "..", "applet.js"), "utf8");
vm.createContext(sandbox);
vm.runInContext(source + "\nthis.__MyApplet = MyApplet;", sandbox);
const MyApplet = sandbox.__MyApplet;

/* Build an instance without touching the UI constructors. */
function makeApplet(filter) {
    const app = Object.create(MyApplet.prototype);
    app._hosts = {};
    app._aliveCount = 0;
    app._progress = null;
    app._state = "idle";
    app._status = "";
    app.filter = filter || "alive";
    app.rowsBox = null;              // _renderRows returns early
    app.statusLabel = null;
    app.startButton = null;
    app.portToggle = null;
    app.portsEntry = null;
    app.progressLabel = null;
    app.settings = { setValue: noop };
    app._refreshPanel = noop;        // needs applet chrome
    app._scheduleRender = noop;      // timer-driven
    return app;
}

/* ---- Tests ------------------------------------------------------- */

console.log("\nState machine, driven by real ipscan.py output:");

const ndjson = fs.readFileSync(process.argv[2] || "/tmp/scan.ndjson", "utf8")
    .split("\n").filter(Boolean);

const app = makeApplet("alive");
ndjson.forEach((line) => app._onEvent(line));

check("returns to idle after done", app._state, "idle");
check("alive count from done event", app._aliveCount, 6);
check("progress cleared at end", app._progress, null);
check("every scanned host retained", Object.keys(app._hosts).length, 30);

const alive = app._visibleHosts();
check("alive filter keeps only responders", alive.length, 6);
check("sorted numerically, not lexically",
    alive.map((h) => h.ip),
    ["192.168.1.5", "192.168.1.10", "192.168.1.15",
     "192.168.1.20", "192.168.1.25", "192.168.1.30"]);
check("late MAC update overwrote the live row",
    alive[0].mac, "a4:5e:60:c1:22:9f");

app.filter = "all";
check("all filter shows the whole range", app._visibleHosts().length, 30);

app.filter = "open";
check("open filter empty with no port scan", app._visibleHosts().length, 0);

console.log("\nSort order edge cases:");
const s = makeApplet("all");
["192.168.1.9", "192.168.1.10", "192.168.1.100", "192.168.1.2", "10.0.0.1"]
    .forEach((ip) => { s._hosts[ip] = { ip, alive: true, ports: [] }; });
check("octets compared as numbers",
    s._visibleHosts().map((h) => h.ip),
    ["10.0.0.1", "192.168.1.2", "192.168.1.9", "192.168.1.10", "192.168.1.100"]);

console.log("\nScan-in-progress detection:");
const p = makeApplet();
check("idle is not scanning", p._isScanning(), false);
["ping", "ports", "hostnames", "cancelling"].forEach((state) => {
    p._state = state;
    check(state + " counts as scanning", p._isScanning(), true);
});

console.log("\nMalformed input is survivable:");
const m = makeApplet();
["", "not json", "{\"event\":", "{\"event\":\"unknown\"}"].forEach((line) => {
    try { m._onEvent(line); } catch (e) { failures++; console.log("  FAIL threw on " + JSON.stringify(line) + ": " + e.message); }
});
check("no state change from junk lines", m._state, "idle");
console.log("  ok   four malformed lines handled without throwing");

console.log(failures === 0 ? "\nAll checks passed.\n" : "\n" + failures + " check(s) failed.\n");
process.exit(failures === 0 ? 0 : 1);
