"""On-demand Windows TCP viewer. Only the current sample is displayed."""

import threading
import time


def _rate(delta, elapsed):
    if delta is None or elapsed is None or elapsed <= 0:
        return "—"
    if not delta:
        return "0 B/s"
    value = delta / elapsed
    if value < 1:
        return "<1 B/s"
    for unit in ("B/s", "KiB/s", "MiB/s", "GiB/s"):
        if value < 1024 or unit == "GiB/s":
            return f"{value:.0f} {unit}" if unit == "B/s" else f"{value:.1f} {unit}"
        value /= 1024


def _endpoint(address, port):
    if address == "*":
        return "—"
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _path_readings(row):
    rtt, retrans = row.get("rtt"), row.get("retrans")
    return (f"{rtt:,} ms" if rtt is not None else "—",
            f"{retrans:,} B" if retrans is not None else "—")


def _traffic(row):
    # Idle but measured rows come before rows with no counters.
    return 1 if row["rx"] is None else -(row["rx"] + row["tx"])


def _coverage(app):
    measured, active = app["measured"], app["established"]
    if not active:
        return "—"
    suffix = "   partial" if 0 < measured < active else ""
    return f"{measured} / {active}{suffix}"


def _identity(row, tick, index):
    # Only verified identities survive across polls. The executable key is
    # opaque and independent of the current set of processes running it.
    if row.get("id") is not None:
        return f"a-{row['id']}"
    if row.get("created"):
        return f"p-{row['pid']}-{row['created']}"
    kind = "app" if "pids" in row else "process"
    return f"unknown-{kind}-{tick}-{index}"


def _labels(row, term):
    name = row["name"] or "Unverified owner"
    pids = [str(pid) for pid in (row["pids"] if "pids" in row else [row["pid"]])]
    if term not in name.casefold():
        # Keep the matching PID visible even when a group has many workers.
        pids.sort(key=lambda pid: term not in pid)
        if not pids or term not in pids[0]:
            return None
    more = f"   +{len(pids) - 2}" if len(pids) > 2 else ""
    return name, ", ".join(pids[:2]) + more


class _Feed:
    """One sampler thread, one pending frame. Tk is only used on the UI thread."""

    def __init__(self, factory, interval):
        self.changed = threading.Condition()
        self.generation = 0
        self.paused = self.closed = False
        self.pending = None
        self.worker = threading.Thread(target=self._poll, args=(factory, interval), daemon=True)
        self.worker.start()

    def take(self):
        with self.changed:
            frame, self.pending = self.pending, None
            return frame

    def _reset(self):
        self.generation += 1
        self.pending = None
        self.changed.notify_all()

    def toggle(self):
        with self.changed:
            self.paused = not self.paused
            self._reset()

    def close(self):
        with self.changed:
            self.closed = True
            self._reset()
        self.worker.join(timeout=1)

    def _poll(self, factory, interval):
        while True:
            with self.changed:
                self.changed.wait_for(lambda: self.closed or not self.paused)
                if self.closed:
                    return
                generation = self.generation
            monitor = None
            while True:
                start = time.monotonic()
                try:
                    if monitor is None:
                        monitor = factory()
                    frame = monitor.sample()
                except Exception:
                    # Retry with a fresh baseline. Don't pass native exception
                    # text (which may contain private data) into the display.
                    monitor = None
                    frame = dict(applications=[], processes=[], elapsed=None,
                                 failed=True, warnings=["TCP sample unavailable."])
                with self.changed:
                    if self.generation != generation:
                        break
                    self.pending = frame
                    remaining = max(0.1, interval - (time.monotonic() - start))
                    if self.changed.wait_for(lambda: self.generation != generation, remaining):
                        break
            # Release the baseline even if the user stays paused indefinitely.
            del monitor, frame


def _table(pane, columns):
    from tkinter import ttk

    body = ttk.Frame(pane)
    body.pack(fill="both", expand=True)
    body.columnconfigure(0, weight=1)
    body.rowconfigure(0, weight=1)
    tree = ttk.Treeview(body, columns=[c[0] for c in columns], show="headings",
                        height=5, selectmode="browse")
    for name, width, anchor in columns:
        tree.heading(name, text=name, anchor=anchor)
        tree.column(name, width=width, minwidth=width, anchor=anchor,
                    stretch=anchor == "w")
    y = ttk.Scrollbar(body, orient="vertical", command=tree.yview)
    x = ttk.Scrollbar(body, orient="horizontal", command=tree.xview)
    tree.configure(yscrollcommand=y.set, xscrollcommand=x.set)
    tree.grid(row=0, column=0, sticky="nsew")
    y.grid(row=0, column=1, sticky="ns")
    x.grid(row=1, column=0, sticky="ew")
    return tree


def _refresh(tree, rows):
    # Update by identity so a reorder cannot move a selection to another row.
    selection = tree.selection()
    visible = selection and tree.bbox(selection[0])
    existing = set(tree.get_children())
    removed = existing - rows.keys()
    if removed:
        tree.delete(*removed)
    for key, values in rows.items():
        if key in existing:
            tree.item(key, values=values)
        else:
            tree.insert("", "end", iid=key, values=values)
    tree.set_children("", *rows)
    if visible and selection[0] in rows:
        tree.see(selection[0])


class _Window:
    def __init__(self, root, feed):
        from tkinter import StringVar, ttk

        self.root, self.feed = root, feed
        self.mode = StringVar(root, value="applications")
        self.frame = {"applications": [], "processes": [], "elapsed": None}
        self.owners, self.chosen, self.tick = {}, {}, 0
        root.title("Sillage · TCP monitor")
        root.geometry(f"{min(1160, root.winfo_screenwidth() - 48)}x690")
        root.minsize(700, 420)
        style = ttk.Style(root)
        style.theme_use("clam")
        paper, ink, muted = "#f5f4ee", "#1c201e", "#535b55"
        style.configure(".", font=("Segoe UI", 10), background=paper, foreground=ink)
        style.configure("Title.TLabel", font=("Segoe UI", 14, "bold"))
        style.configure("Hint.TLabel", foreground=muted)
        style.configure("Mode.Toolbutton", padding=(10, 5), borderwidth=0)
        style.map("Mode.Toolbutton", background=[("selected", "#e0e3d9"), ("active", "#edeee5")],
                  foreground=[("selected", ink), ("!selected", muted)])
        style.configure("Treeview", rowheight=28, background=paper, fieldbackground=paper,
                        borderwidth=0)
        style.map("Treeview", background=[("selected", "#fae8da")],
                  foreground=[("selected", "#8f3015")])
        style.configure("Treeview.Heading", padding=5, foreground=muted, background="#e6e7de",
                        borderwidth=0, font=("Segoe UI", 9, "bold"))
        main = ttk.Frame(root, padding=(18, 12))
        main.pack(fill="both", expand=True)
        bar = ttk.Frame(main)
        bar.pack(fill="x")
        ttk.Label(bar, text="Sillage", style="Title.TLabel").pack(side="left")
        ttk.Label(bar, text="TCP monitor", style="Hint.TLabel").pack(side="left", padx=14)
        self.button = ttk.Button(bar, command=self.toggle, text="Pause")
        self.button.pack(side="right")
        self.status = ttk.Label(bar, text="Starting…")
        self.status.pack(side="right", padx=14)
        self.warning = ttk.Label(main, foreground="#904b07", wraplength=640)
        self.warning.pack(fill="x")
        panes = ttk.Panedwindow(main, orient="vertical")
        panes.pack(fill="both", expand=True)
        top, bottom = ttk.Frame(panes), ttk.Frame(panes)
        panes.add(top, weight=1)
        panes.add(bottom, weight=1)
        header = ttk.Frame(top)
        header.pack(fill="x", pady=(0, 7))
        self.modes = {}
        for mode in ("applications", "processes"):
            option = ttk.Radiobutton(header, text=mode.title(), value=mode, variable=self.mode,
                                     command=self._owners, style="Mode.Toolbutton")
            option.pack(side="left")
            self.modes[mode] = option
        self.summary = ttk.Label(header, style="Hint.TLabel")
        self.summary.pack(side="left", padx=10)
        self.search = ttk.Entry(header, width=22)
        self.search.pack(side="right")
        ttk.Label(header, text="Name or PID", style="Hint.TLabel").pack(side="right", padx=8)
        self.search.bind("<KeyRelease>", lambda event: self._owners())
        root.bind("<Control-f>", lambda event: self.search.focus_set())
        self.table = _table(top, [
            ("Name", 185, "w"), ("PID", 160, "e"), ("Sockets", 82, "e"),
            ("Download", 116, "e"), ("Upload", 116, "e"), ("Measured / established", 196, "e"),
        ])
        self.detail = ttk.Label(bottom, text="Select an application to inspect its TCP sockets")
        self.detail.pack(anchor="w", pady=(10, 7))
        self.sockets = _table(bottom, [
            ("PID", 78, "e"), ("Remote endpoint", 162, "w"), ("Local endpoint", 162, "w"),
            ("State", 112, "w"), ("Download", 105, "e"), ("Upload", 105, "e"),
            ("RTT", 80, "e"), ("Retransmitted", 134, "e"), ("Measurement", 132, "w"),
        ])
        self.table.bind("<<TreeviewSelect>>", self._connections)
        note = ("TCP only. Rates cover measured connections. A dash means unavailable.\n"
                "RTT is the smoothed round-trip time. Retransmitted bytes cover the last interval.")
        ttk.Label(main, style="Hint.TLabel", text=note, wraplength=640).pack(anchor="w", pady=(8, 0))
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.timer = root.after(0, self._update)

    def _update(self):
        frame = self.feed.take()
        if frame is not None:
            self.tick += 1
            self.frame = frame
            if frame.get("failed"):
                self.status.configure(text="Retrying…", foreground="#904b07")
            else:
                self.status.configure(text=time.strftime("Live   %H:%M:%S"), foreground="#087253")
            self.warning.configure(text="   ".join(frame["warnings"]))
            self._owners()
        self.timer = self.root.after(100, self._update)

    def _owners(self):
        mode = self.mode.get()
        grouped = mode == "applications"
        self.table.heading("Name", text="Application" if grouped else "Process")
        self.table.heading("PID", text="PIDs" if grouped else "PID")
        term = self.search.get().strip().casefold()
        elapsed = self.frame["elapsed"]
        self.owners = {}
        rows = {}
        for index, owner in enumerate(sorted(self.frame[mode], key=_traffic)):
            labels = _labels(owner, term)
            if not labels:
                continue
            key = _identity(owner, self.tick, index)
            self.owners[key] = owner
            rows[key] = (*labels, len(owner["connections"]), _rate(owner["rx"], elapsed),
                         _rate(owner["tx"], elapsed), _coverage(owner))
        self.summary.configure(text=str(len(rows)))
        _refresh(self.table, rows)
        # Choose a first verified row once per view. A vanished owner must
        # leave the drill-down empty instead of silently switching targets.
        if mode not in self.chosen:
            for key, owner in self.owners.items():
                if owner.get("id") is not None or owner.get("created"):
                    self.chosen[mode] = key
                    break
        key = self.chosen.get(mode)
        if key in rows and not self.table.selection():
            self.table.selection_set(key)
            self.table.focus(key)
            self.table.see(key)
        self._connections()

    def _connections(self, event=None):
        mode = self.mode.get()
        selected = self.table.selection()
        owner = self.owners.get(selected[0]) if selected else None
        rows = {}
        subject = "an application" if mode == "applications" else "a process"
        title = f"Select {subject} to inspect its TCP sockets"
        if owner:
            self.chosen[mode] = selected[0]
            name = owner["name"] or "Unverified owner"
            pids = self.table.set(selected[0], "PID")
            plural = len(owner.get("pids", ())) > 1
            title = f"{name}   ·   {'PIDs' if plural else 'PID'} {pids}"
            elapsed = self.frame["elapsed"]
            for index, c in enumerate(sorted(owner["connections"], key=_traffic)):
                local = _endpoint(c["local"], c["lport"])
                remote = _endpoint(c["remote"], c["rport"])
                created = c["created"]
                key = f"{selected[0]}-{c['pid']}-{created}-{c['family']}-{local}-{remote}"
                if not created or key in rows or c["status"] == "ambiguous":
                    key = f"{selected[0]}-row-{self.tick}-{index}"
                rows[key] = (c["pid"], remote, local, c["state"].replace("_", " ").capitalize(),
                             _rate(c["rx"], elapsed), _rate(c["tx"], elapsed),
                             *_path_readings(c), c["status"].capitalize())
        self.detail.configure(text=title)
        _refresh(self.sockets, rows)

    def toggle(self):
        self.feed.toggle()
        if not self.feed.paused:
            self.frame = {"applications": [], "processes": [], "elapsed": None}
            self.warning.configure(text="")
            self._owners()
        self.button.configure(text="Resume" if self.feed.paused else "Pause")
        self.status.configure(text="Paused" if self.feed.paused else "Starting…", foreground="#535b55")

    def close(self):
        self.root.after_cancel(self.timer)
        self.feed.close()
        self.root.destroy()


def run(factory, interval):
    """Open the viewer only on explicit request. The CLI works without Tk."""
    import tkinter as tk

    root = tk.Tk()
    feed = _Feed(factory, interval)
    try:
        _Window(root, feed)
        root.mainloop()
    finally:
        if not feed.closed:
            feed.close()
            root.destroy()
