/*
 * IP Scanner — a Cinnamon applet
 *
 * Discovers hosts on a local IPv4 range from the panel. ICMP discovery uses
 * `ping`; optional TCP checks use Python sockets. No root, no daemon.
 *
 * scripts/ipscan.py streams one JSON object per line while it runs, and this
 * file reads those lines asynchronously so the table fills during the scan
 * instead of after it.
 *
 * Only scan networks you own or are authorised to test.
 */

const Applet = imports.ui.applet;
const PopupMenu = imports.ui.popupMenu;
const Settings = imports.ui.settings;
const Util = imports.misc.util;

const St = imports.gi.St;
const Clutter = imports.gi.Clutter;
const GLib = imports.gi.GLib;
const Gio = imports.gi.Gio;
const Pango = imports.gi.Pango;

const Mainloop = imports.mainloop;
const Gettext = imports.gettext;

const UUID = "ipscan@jonathan";

/* Scan lifecycle, mirroring the states the backend reports. */
const IDLE = "idle";
const PINGING = "ping";
const PORTS = "ports";
const HOSTNAMES = "hostnames";
const CANCELLING = "cancelling";

const FILTERS = ["alive", "all", "open"];

/* St struggles well before this, and nobody reads 2000 rows in a panel. */
const MAX_ROWS = 400;

Gettext.bindtextdomain(UUID, GLib.get_home_dir() + "/.local/share/locale");

function _(text) {
    let translated = Gettext.dgettext(UUID, text);
    return translated !== text ? translated : Gettext.gettext(text);
}

/* ------------------------------------------------------------------ *
 * Compatibility helpers (Cinnamon moved to Clutter 7 in 5.4)
 * ------------------------------------------------------------------ */

function addChild(parent, child) {
    if (typeof parent.add_child === "function")
        parent.add_child(child);
    else
        parent.add_actor(child);
}

function setScrollChild(scrollView, child) {
    if (typeof scrollView.add_actor === "function")
        scrollView.add_actor(child);
    else if (typeof scrollView.set_child === "function")
        scrollView.set_child(child);
    else
        scrollView.add_child(child);
}

function setScrollPolicy(scrollView) {
    try {
        scrollView.set_policy(St.PolicyType.NEVER, St.PolicyType.AUTOMATIC);
        return;
    } catch (e) { /* fall through */ }
    try {
        const Gtk = imports.gi.Gtk;
        scrollView.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC);
    } catch (e) {
        global.logWarning(UUID + ": could not set scroll policy: " + e);
    }
}

/* GJS returns lines as a string, a Uint8Array or a ByteArray depending on
 * version, and null at end of stream. */
function finishLine(stream, result) {
    if (typeof stream.read_line_finish_utf8 === "function") {
        let [text] = stream.read_line_finish_utf8(result);
        return text;
    }
    let [data] = stream.read_line_finish(result);
    if (data === null || data === undefined)
        return null;
    if (typeof data === "string")
        return data;
    try {
        return imports.byteArray.toString(data);
    } catch (e) { /* fall through */ }
    try {
        return String.fromCharCode.apply(null, data);
    } catch (e) {
        return null;
    }
}

function scale() {
    return global.ui_scale || 1;
}

/* Sort key so 192.168.1.9 comes before 192.168.1.10. */
function ipKey(ip) {
    let parts = ip.split(".");
    if (parts.length !== 4)
        return 0;
    return (((+parts[0] * 256) + (+parts[1])) * 256 + (+parts[2])) * 256 + (+parts[3]);
}

/* ------------------------------------------------------------------ */

function MyApplet(metadata, orientation, panel_height, instance_id) {
    this._init(metadata, orientation, panel_height, instance_id);
}

MyApplet.prototype = {
    __proto__: Applet.TextIconApplet.prototype,

    _init: function (metadata, orientation, panel_height, instance_id) {
        Applet.TextIconApplet.prototype._init.call(this, orientation, panel_height, instance_id);

        this._metadata = metadata;
        this._orientation = orientation;
        this._scriptPath = GLib.build_filenamev([metadata.path, "scripts", "ipscan.py"]);

        /* Scan state */
        this._state = IDLE;
        this._hosts = {};          // ip -> host record
        this._aliveCount = 0;
        this._progress = null;
        this._status = "";
        this._statusKind = "normal";
        this._proc = null;
        this._stdout = null;
        this._cancellable = null;
        this._killTimer = 0;
        this._renderTimer = 0;

        try {
            this._loadSettings(instance_id);
            this._buildPanelButton();
            this._buildMenu();

            this._refreshChrome();
            this._renderRows();

            if (!this.rangeFrom || !this.rangeTo)
                this._detectSubnet();
        } catch (e) {
            global.logError(UUID + ": failed to start: " + e);
        }
    },

    /* -------------------------------------------------------------- *
     * Settings
     * -------------------------------------------------------------- */

    _loadSettings: function (instance_id) {
        this.settings = new Settings.AppletSettings(this, UUID, instance_id);
        const IN = Settings.BindingDirection.IN;

        this.settings.bindProperty(IN, "range-from", "rangeFrom", null, null);
        this.settings.bindProperty(IN, "range-to", "rangeTo", null, null);
        this.settings.bindProperty(IN, "ports", "ports", null, null);
        this.settings.bindProperty(IN, "port-scan", "portScan", null, null);
        this.settings.bindProperty(IN, "filter", "filter", null, null);
        this.settings.bindProperty(IN, "resolve-hostnames", "resolveHostnames", null, null);
        this.settings.bindProperty(IN, "concurrency", "concurrency", null, null);
        this.settings.bindProperty(IN, "timeout", "timeout", null, null);
        this.settings.bindProperty(IN, "show-count", "showCount",
            () => this._refreshPanel(), null);
        this.settings.bindProperty(IN, "menu-width", "menuWidth",
            () => this._onGeometryChanged(), null);
        this.settings.bindProperty(IN, "menu-height", "menuHeight",
            () => this._onGeometryChanged(), null);
    },

    _onGeometryChanged: function () {
        if (!this.menu)
            return;
        this._applyGeometry();
    },

    /* -------------------------------------------------------------- *
     * Panel button
     * -------------------------------------------------------------- */

    _buildPanelButton: function () {
        try {
            this.set_applet_icon_symbolic_path(
                GLib.build_filenamev([this._metadata.path, "icons", "ipscan-symbolic.svg"]));
        } catch (e) {
            this.set_applet_icon_symbolic_name("network-workgroup-symbolic");
        }
        this.set_applet_tooltip(_("IP Scanner"));

        /* Middle-click starts or stops a scan, as in the original. */
        this.actor.connect("button-press-event", (actor, event) => {
            if (event.get_button() === 2) {
                this._toggleScan();
                return Clutter.EVENT_STOP;
            }
            return Clutter.EVENT_PROPAGATE;
        });

        let redetect = new PopupMenu.PopupIconMenuItem(
            _("Redetect local subnet"), "network-workgroup-symbolic", St.IconType.SYMBOLIC);
        redetect.connect("activate", () => this._detectSubnet());
        this._applet_context_menu.addMenuItem(redetect);

        let copy = new PopupMenu.PopupIconMenuItem(
            _("Copy results"), "edit-copy-symbolic", St.IconType.SYMBOLIC);
        copy.connect("activate", () => this._copyResults());
        this._applet_context_menu.addMenuItem(copy);
    },

    /* -------------------------------------------------------------- *
     * Menu
     * -------------------------------------------------------------- */

    _buildMenu: function () {
        this.menuManager = new PopupMenu.PopupMenuManager(this);
        this.menu = new Applet.AppletPopupMenu(this, this._orientation);
        this.menuManager.addMenu(this.menu);
        this.menu.actor.add_style_class_name("ipscan-popup");

        let section = new PopupMenu.PopupMenuSection();
        this.menu.addMenuItem(section);

        this.mainBox = new St.BoxLayout({ vertical: true, style_class: "ipscan-menu" });
        addChild(section.actor, this.mainBox);

        this._buildHeader();
        this._buildForm();
        this._buildTable();
        this._buildStatusBar();

        this._applyGeometry();

        this.menu.connect("open-state-changed", (menu, open) => {
            if (open && !this.rangeFrom)
                this._detectSubnet();
        });
    },

    _buildHeader: function () {
        let row = new St.BoxLayout({ style_class: "ipscan-header" });

        let title = new St.Label({ text: _("IP Scanner"), style_class: "ipscan-title" });
        title.set_x_expand(true);
        addChild(row, title);

        this.progressLabel = new St.Label({ text: "", style_class: "ipscan-progress" });
        addChild(row, this.progressLabel);

        addChild(this.mainBox, row);
    },

    _buildForm: function () {
        let form = new St.BoxLayout({ vertical: true, style_class: "ipscan-form" });

        /* From / To */
        this.fromEntry = this._makeEntry(this.rangeFrom || "");
        this.toEntry = this._makeEntry(this.rangeTo || "");
        addChild(form, this._fieldRow(_("From"), this.fromEntry));
        addChild(form, this._fieldRow(_("To"), this.toEntry));

        /* Ports + toggle */
        this.portsEntry = this._makeEntry(this.ports || "22,80,443");
        let portsRow = this._fieldRow(_("Ports"), this.portsEntry);

        this.portToggle = new St.Button({
            label: this.portScan ? _("on") : _("off"),
            style_class: "ipscan-toggle",
            can_focus: true
        });
        this.portToggle.connect("clicked", () => this._togglePortScan());
        addChild(portsRow, this.portToggle);
        addChild(form, portsRow);

        /* Filter + Start */
        let actionRow = new St.BoxLayout({ style_class: "ipscan-row" });

        let showLabel = new St.Label({ text: _("Show"), style_class: "ipscan-fieldlabel" });
        showLabel.set_y_align(Clutter.ActorAlign.CENTER);
        addChild(actionRow, showLabel);

        this.filterButton = new St.Button({
            label: this._filterLabel(),
            style_class: "ipscan-filter",
            can_focus: true
        });
        this.filterButton.set_x_expand(true);
        this.filterButton.connect("clicked", () => this._cycleFilter());
        addChild(actionRow, this.filterButton);

        this.startButton = new St.Button({
            label: _("Start"),
            style_class: "ipscan-start",
            can_focus: true
        });
        this.startButton.connect("clicked", () => this._toggleScan());
        addChild(actionRow, this.startButton);

        addChild(form, actionRow);
        addChild(this.mainBox, form);
    },

    _fieldRow: function (labelText, entry) {
        let row = new St.BoxLayout({ style_class: "ipscan-row" });
        let label = new St.Label({ text: labelText, style_class: "ipscan-fieldlabel" });
        label.set_y_align(Clutter.ActorAlign.CENTER);
        addChild(row, label);
        entry.set_x_expand(true);
        addChild(row, entry);
        return row;
    },

    _makeEntry: function (text) {
        let entry = new St.Entry({
            text: text,
            style_class: "ipscan-entry",
            can_focus: true
        });

        /* A popup menu holds the keyboard grab, so clicking an entry has to
         * hand key focus over explicitly or typing goes nowhere. */
        entry.connect("button-press-event", () => {
            global.stage.set_key_focus(entry.clutter_text);
            return Clutter.EVENT_PROPAGATE;
        });
        entry.clutter_text.connect("activate", () => {
            this._toggleScan();
            return Clutter.EVENT_STOP;
        });
        entry.clutter_text.set_single_line_mode(true);

        return entry;
    },

    _buildTable: function () {
        let head = new St.BoxLayout({ style_class: "ipscan-thead" });
        [[_("IP"), "ip"], [_("Ping"), "ping"], [_("Host"), "host"], [_("Ports"), "ports"]]
            .forEach((column) => {
                let label = new St.Label({
                    text: column[0],
                    style_class: "ipscan-th ipscan-col-" + column[1]
                });
                if (column[1] === "host")
                    label.set_x_expand(true);
                addChild(head, label);
            });
        addChild(this.mainBox, head);

        this.scrollView = new St.ScrollView({ style_class: "ipscan-scroll" });
        setScrollPolicy(this.scrollView);
        this.scrollView.set_x_expand(true);

        this.rowsBox = new St.BoxLayout({ vertical: true, style_class: "ipscan-rows" });
        setScrollChild(this.scrollView, this.rowsBox);
        addChild(this.mainBox, this.scrollView);
    },

    _buildStatusBar: function () {
        let row = new St.BoxLayout({ style_class: "ipscan-statusbar" });
        this.statusLabel = new St.Label({ text: "", style_class: "ipscan-status" });
        this.statusLabel.clutter_text.set_line_wrap(true);
        this.statusLabel.set_x_expand(true);
        addChild(row, this.statusLabel);
        addChild(this.mainBox, row);
    },

    _applyGeometry: function () {
        let width = Math.round((this.menuWidth || 520) * scale());
        let height = Math.round((this.menuHeight || 300) * scale());
        this.mainBox.set_width(width);
        this.scrollView.set_height(height);
        this.rowsBox.set_width(width - Math.round(44 * scale()));
    },

    /* -------------------------------------------------------------- *
     * Form actions
     * -------------------------------------------------------------- */

    _togglePortScan: function () {
        this.portScan = !this.portScan;
        this.settings.setValue("port-scan", this.portScan);
        this.portToggle.set_label(this.portScan ? _("on") : _("off"));
        this._refreshChrome();
    },

    _filterLabel: function () {
        if (this.filter === "all")
            return _("All scanned hosts");
        if (this.filter === "open")
            return _("Hosts with open ports");
        return _("Alive hosts");
    },

    _cycleFilter: function () {
        let index = FILTERS.indexOf(this.filter);
        this.filter = FILTERS[(index + 1) % FILTERS.length];
        this.settings.setValue("filter", this.filter);
        this.filterButton.set_label(this._filterLabel());
        /* Filters only hide rows. They never start another scan. */
        this._renderRows();
    },

    _isScanning: function () {
        return this._state === PINGING || this._state === PORTS ||
               this._state === HOSTNAMES || this._state === CANCELLING;
    },

    _toggleScan: function () {
        if (this._isScanning())
            this._cancelScan();
        else
            this._startScan();
    },

    /* -------------------------------------------------------------- *
     * Subnet detection
     * -------------------------------------------------------------- */

    _detectSubnet: function () {
        let command = "python3 " + GLib.shell_quote(this._scriptPath) + " --detect";
        try {
            Util.spawnCommandLineAsyncIO(command, (stdout) => {
                let payload = null;
                try {
                    payload = JSON.parse(stdout);
                } catch (e) { /* handled below */ }

                if (!payload || !payload.ok) {
                    this._setStatus(
                        (payload && payload.error) ||
                        _("The local subnet could not be detected. Enter a range by hand."),
                        "warn");
                    return;
                }

                this.rangeFrom = payload["from"];
                this.rangeTo = payload["to"];
                this.settings.setValue("range-from", this.rangeFrom);
                this.settings.setValue("range-to", this.rangeTo);
                if (this.fromEntry)
                    this.fromEntry.set_text(this.rangeFrom);
                if (this.toEntry)
                    this.toEntry.set_text(this.rangeTo);

                this._setStatus(
                    payload.interface + " · " + payload.cidr + " · " +
                    payload.count + " " + _("addresses"), "normal");
            });
        } catch (e) {
            global.logError(UUID + ": subnet detection failed: " + e);
        }
    },

    /* -------------------------------------------------------------- *
     * Scanning
     * -------------------------------------------------------------- */

    _startScan: function () {
        if (this._isScanning())
            return;

        let from = this.fromEntry.get_text().trim();
        let to = this.toEntry.get_text().trim();
        let ports = this.portsEntry.get_text().trim();

        if (!from || !to) {
            this._setStatus(_("Enter a start and end address."), "error");
            return;
        }

        /* Remember what was typed, so the next scan starts where this one did. */
        this.rangeFrom = from;
        this.rangeTo = to;
        this.ports = ports;
        this.settings.setValue("range-from", from);
        this.settings.setValue("range-to", to);
        this.settings.setValue("ports", ports);

        let argv = ["python3", this._scriptPath, "--from", from, "--to", to,
                    "--concurrency", String(this.concurrency || 64),
                    "--timeout", String(this.timeout || 1)];
        if (this.portScan && ports)
            argv.push("--ports", ports);
        if (!this.resolveHostnames)
            argv.push("--no-hostnames");

        this._hosts = {};
        this._aliveCount = 0;
        this._progress = null;
        this._state = PINGING;
        this._setStatus(_("Starting…"), "normal");
        this._renderRows();
        this._refreshChrome();

        try {
            this._cancellable = new Gio.Cancellable();
            this._proc = Gio.Subprocess.new(argv,
                Gio.SubprocessFlags.STDOUT_PIPE | Gio.SubprocessFlags.STDERR_SILENCE);
            this._stdout = new Gio.DataInputStream({
                base_stream: this._proc.get_stdout_pipe()
            });
            this._readNextLine();

            this._proc.wait_async(null, (proc, result) => {
                try {
                    proc.wait_finish(result);
                } catch (e) { /* already gone */ }
                this._onProcessExit();
            });
        } catch (e) {
            this._state = IDLE;
            this._setStatus(_("The scanner could not be started: ") + e, "error");
            global.logError(UUID + ": " + e);
            this._refreshChrome();
        }
    },

    _readNextLine: function () {
        if (!this._stdout)
            return;

        this._stdout.read_line_async(GLib.PRIORITY_DEFAULT, this._cancellable,
            (stream, result) => {
                let line;
                try {
                    line = finishLine(stream, result);
                } catch (e) {
                    return;   // cancelled, or the pipe closed under us
                }
                if (line === null || line === undefined) {
                    this._closeStream();
                    return;
                }
                if (line.length > 0)
                    this._onEvent(line);
                this._readNextLine();
            });
    },

    _onEvent: function (line) {
        let event;
        try {
            event = JSON.parse(line);
        } catch (e) {
            return;   // partial or malformed line; skip it
        }

        switch (event.event) {
            case "start":
                this._setStatus(_("Scanning ") + event["from"] + " – " + event["to"], "normal");
                break;

            case "phase":
                this._state = event.phase;
                this._progress = { done: 0, total: event.total };
                this._refreshChrome();
                break;

            case "progress":
                this._progress = { done: event.done, total: event.total };
                this._aliveCount = event.alive;
                this._refreshChrome();
                break;

            case "host":
                this._hosts[event.ip] = event;
                this._scheduleRender();
                break;

            case "error":
                this._setStatus(event.message, "error");
                break;

            case "done":
                this._aliveCount = event.alive;
                this._progress = null;
                this._state = IDLE;
                if (event.cancelled) {
                    this._setStatus(
                        _("Cancelled after ") + event.scanned + " " + _("addresses"), "warn");
                } else {
                    this._setStatus(
                        event.alive + " " + _("alive") + " · " +
                        event.scanned + " " + _("scanned") + " · " +
                        event.elapsed + "s", "good");
                }
                this._renderRows();
                this._refreshChrome();
                break;
        }
    },

    _cancelScan: function () {
        if (!this._proc || this._state === CANCELLING)
            return;

        this._state = CANCELLING;
        this._setStatus(_("Stopping…"), "warn");
        this._refreshChrome();

        try {
            this._proc.send_signal(15);   // SIGTERM: let it finish in-flight probes
        } catch (e) { /* already exited */ }

        /* If it has not gone in three seconds, insist. */
        if (this._killTimer)
            Mainloop.source_remove(this._killTimer);
        this._killTimer = Mainloop.timeout_add_seconds(3, () => {
            this._killTimer = 0;
            if (this._proc) {
                try {
                    this._proc.force_exit();
                } catch (e) { /* already exited */ }
            }
            return false;
        });
    },

    _closeStream: function () {
        if (this._stdout) {
            try {
                this._stdout.close(null);
            } catch (e) { /* already closed */ }
            this._stdout = null;
        }
    },

    _onProcessExit: function () {
        this._closeStream();
        this._proc = null;
        if (this._killTimer) {
            Mainloop.source_remove(this._killTimer);
            this._killTimer = 0;
        }
        if (this._state !== IDLE) {
            this._state = IDLE;
            this._refreshChrome();
        }
    },

    /* -------------------------------------------------------------- *
     * Rendering
     * -------------------------------------------------------------- */

    /* Host events arrive in bursts. Coalesce them so a /24 does not trigger
     * hundreds of full table rebuilds. */
    _scheduleRender: function () {
        if (this._renderTimer)
            return;
        this._renderTimer = Mainloop.timeout_add(250, () => {
            this._renderTimer = 0;
            this._renderRows();
            return false;
        });
    },

    _visibleHosts: function () {
        let all = [];
        for (let ip in this._hosts)
            all.push(this._hosts[ip]);

        let filtered = all.filter((host) => {
            if (this.filter === "all")
                return true;
            if (this.filter === "open")
                return host.ports && host.ports.length > 0;
            return host.alive;
        });

        filtered.sort((a, b) => ipKey(a.ip) - ipKey(b.ip));
        return filtered;
    },

    _renderRows: function () {
        if (!this.rowsBox)
            return;

        this.rowsBox.destroy_all_children();
        let hosts = this._visibleHosts();

        if (hosts.length === 0) {
            let message = this._isScanning()
                ? _("Scanning…")
                : (Object.keys(this._hosts).length > 0
                    ? _("No hosts match this filter.")
                    : _("Press Start to scan the range."));
            let empty = new St.Label({ text: message, style_class: "ipscan-empty" });
            empty.set_x_expand(true);
            addChild(this.rowsBox, empty);
            return;
        }

        let shown = hosts.slice(0, MAX_ROWS);
        shown.forEach((host) => addChild(this.rowsBox, this._makeRow(host)));

        if (hosts.length > shown.length) {
            let more = new St.Label({
                text: _("…and ") + (hosts.length - shown.length) + " " + _("more"),
                style_class: "ipscan-empty"
            });
            addChild(this.rowsBox, more);
        }
    },

    _makeRow: function (host) {
        let row = new St.BoxLayout({ style_class: "ipscan-tr" });
        if (!host.alive)
            row.add_style_class_name("ipscan-tr-dead");

        let ip = new St.Label({ text: host.ip, style_class: "ipscan-td ipscan-col-ip" });
        addChild(row, ip);

        let latency = "—";
        if (host.ping_ms !== null && host.ping_ms !== undefined)
            latency = (host.ping_ms < 1 ? "<1" : host.ping_ms.toFixed(1)) + " ms";
        let ping = new St.Label({ text: latency, style_class: "ipscan-td ipscan-col-ping" });
        if (host.alive)
            ping.add_style_class_name("ipscan-alive");
        addChild(row, ping);

        let name = host.hostname || host.mac || "—";
        let hostLabel = new St.Label({ text: name, style_class: "ipscan-td ipscan-col-host" });
        hostLabel.set_x_expand(true);
        hostLabel.clutter_text.set_ellipsize(Pango.EllipsizeMode.END);
        addChild(row, hostLabel);

        let portText = (host.ports && host.ports.length) ? host.ports.join(",") : "—";
        let portsLabel = new St.Label({
            text: portText,
            style_class: "ipscan-td ipscan-col-ports"
        });
        portsLabel.clutter_text.set_ellipsize(Pango.EllipsizeMode.END);
        if (host.ports && host.ports.length)
            portsLabel.add_style_class_name("ipscan-open");
        addChild(row, portsLabel);

        return row;
    },

    _setStatus: function (text, kind) {
        this._status = text || "";
        this._statusKind = kind || "normal";
        if (!this.statusLabel)
            return;
        this.statusLabel.set_text(this._status);
        ["ipscan-status-error", "ipscan-status-warn", "ipscan-status-good"]
            .forEach((name) => this.statusLabel.remove_style_class_name(name));
        if (kind === "error")
            this.statusLabel.add_style_class_name("ipscan-status-error");
        else if (kind === "warn")
            this.statusLabel.add_style_class_name("ipscan-status-warn");
        else if (kind === "good")
            this.statusLabel.add_style_class_name("ipscan-status-good");
    },

    _refreshChrome: function () {
        let scanning = this._isScanning();

        if (this.startButton) {
            this.startButton.set_label(scanning ? _("Stop") : _("Start"));
            if (scanning)
                this.startButton.add_style_class_name("ipscan-start-active");
            else
                this.startButton.remove_style_class_name("ipscan-start-active");
        }

        if (this.portToggle) {
            this.portToggle.set_label(this.portScan ? _("on") : _("off"));
            if (this.portScan)
                this.portToggle.add_style_class_name("ipscan-toggle-on");
            else
                this.portToggle.remove_style_class_name("ipscan-toggle-on");
        }

        if (this.portsEntry)
            this.portsEntry.reactive = !!this.portScan;

        if (this.progressLabel) {
            let text = "";
            if (this._state === CANCELLING) {
                text = _("Stopping…");
            } else if (this._progress && scanning) {
                let verb = this._state === PORTS ? _("Ports")
                         : this._state === HOSTNAMES ? _("Names")
                         : _("Pinging");
                text = verb + " " + this._progress.done + "/" + this._progress.total;
            }
            this.progressLabel.set_text(text);
        }

        this._refreshPanel();
    },

    _refreshPanel: function () {
        if (this.showCount === false) {
            this.set_applet_label("");
            this.hide_applet_label(true);
        } else {
            this.set_applet_label(" " + this._aliveCount);
            this.hide_applet_label(false);
        }

        let tooltip = _("IP Scanner");
        if (this._isScanning() && this._progress) {
            tooltip = _("Scanning") + " " + this._progress.done + "/" + this._progress.total;
        } else if (this._aliveCount > 0) {
            tooltip = this._aliveCount + " " + _("hosts alive");
        }
        this.set_applet_tooltip(tooltip);
    },

    _copyResults: function () {
        let hosts = this._visibleHosts();
        if (hosts.length === 0)
            return;

        let lines = ["IP\tPing\tHost\tPorts"];
        hosts.forEach((host) => {
            let latency = (host.ping_ms === null || host.ping_ms === undefined)
                ? "-" : host.ping_ms + " ms";
            lines.push([
                host.ip,
                latency,
                host.hostname || host.mac || "-",
                (host.ports && host.ports.length) ? host.ports.join(",") : "-"
            ].join("\t"));
        });

        let text = lines.join("\n");
        try {
            St.Clipboard.get_default().set_text(St.ClipboardType.CLIPBOARD, text);
        } catch (e) {
            try {
                St.Clipboard.get_default().set_text(text);
            } catch (e2) {
                global.logError(UUID + ": clipboard unavailable: " + e2);
            }
        }
    },

    /* -------------------------------------------------------------- *
     * Applet lifecycle
     * -------------------------------------------------------------- */

    on_applet_clicked: function () {
        this.menu.toggle();
    },

    on_orientation_changed: function (orientation) {
        this._orientation = orientation;
        if (this.menu && typeof this.menu.setOrientation === "function")
            this.menu.setOrientation(orientation);
    },

    on_applet_removed_from_panel: function () {
        /* Never leave a scan running behind a removed applet. */
        if (this._cancellable) {
            try {
                this._cancellable.cancel();
            } catch (e) { /* ignore */ }
        }
        if (this._proc) {
            try {
                this._proc.force_exit();
            } catch (e) { /* ignore */ }
            this._proc = null;
        }
        this._closeStream();

        [this._killTimer, this._renderTimer].forEach((id) => {
            if (id)
                Mainloop.source_remove(id);
        });
        this._killTimer = 0;
        this._renderTimer = 0;

        if (this.settings)
            this.settings.finalize();
    }
};

function main(metadata, orientation, panel_height, instance_id) {
    return new MyApplet(metadata, orientation, panel_height, instance_id);
}
