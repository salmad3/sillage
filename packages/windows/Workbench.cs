// A single offline WebView. No loopback server, shell commands or path access
// from the document. The child engine holds the history lock until EOF.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using System.Threading;
using System.Security.Cryptography;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;
using Microsoft.Win32;
using Timer = System.Windows.Forms.Timer;
using Map = System.Collections.Generic.Dictionary<string, object>;

sealed class Workbench : Form
{
    const string Origin = "https://sillage.invalid/";
    const string PrefKey = @"Software\Sillage\Workbench";
    const string ReopenSignal = @"Local\Sillage.Workbench.Reopen";
    const int MiB = 1024 * 1024;
    static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);
    static readonly HashSet<string> Actions = new HashSet<string> {
        "snapshot", "liveGraph", "pause", "resume", "clear", "retention", "alertSnapshots", "history", "identity",
        "preferences", "rules", "triage", "review", "ackGroup", "investigate", "eventDetail", "investigator", "agentAccess",
        "siteTraffic", "spikeDetail", "tabTraffic", "transportReport", "transportOptions", "braveLink", "demoTrace", "pickTrace",
        "runs", "run", "removeRun", "changes", "map", "check", "provider", "scanStatus", "cancelScan"
    };
    static readonly string[] CloseModes = { "keep", "quit" };
    readonly WebView2 view = new WebView2 { Dock = DockStyle.Fill, AllowExternalDrop = false };
    readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength = 16 * MiB, RecursionLimit = 16 };
    readonly Timer tick = new Timer();
    readonly Timer deadline = new Timer { Interval = 75000 };
    readonly NotifyIcon tray = new NotifyIcon { Text = "Sillage", Icon = Mark(SystemInformation.SmallIconSize) };
    readonly ToolStripMenuItem pause = new ToolStripMenuItem("Pause monitoring");
    // The page polls only while visible. Covering or minimizing the window
    // can hide the page while the form is still open.
    readonly Timer refresh = new Timer { Interval = 3000 };
    EventWaitHandle reopen;
    RegisteredWaitHandle listener;
    string folder;
    readonly bool verify;
    readonly bool sampling;
    readonly Map settings = new Map();
    Process engine;
    StreamWriter requests;
    StreamReader replies;
    bool exiting, quitting, dialog, navigated, connected, failed;
    bool selectingScan;
    int ticket;
    int result = 1;

    [STAThread]
    static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        bool verify = args.Length == 1 && args[0] == "--verify";
        if (args.Length > 0 && !verify) return 1;
        if (!verify && ShowRunning(ReopenSignal)) return 0;
        // Always use this app's private WebView profile and installed runtime.
        foreach (DictionaryEntry entry in Environment.GetEnvironmentVariables()) {
            var key = (string)entry.Key;
            if (key.StartsWith("WEBVIEW2_", StringComparison.OrdinalIgnoreCase))
                Environment.SetEnvironmentVariable(key, null);
        }
        using (var window = new Workbench(verify)) {
            Application.Run(window);
            // Let EOF close the native receiver, flush SQLite and release ETW.
            // The verification process also removes its temporary WebView data.
            using (var child = window.engine) {
                if (child != null && (!child.WaitForExit(25000) || child.ExitCode != 0)) return 1;
            }
            return window.result;
        }
    }

    Workbench(bool verify)
    {
        this.verify = verify;
        // The QA driver sets this only for its disposable --verify child.
        // A regular launch never consults this variable or uses test files.
        sampling = verify && Environment.GetEnvironmentVariable("SILLAGE_VERIFY_SAMPLING") == "1";
        Text = typeof(Workbench).Assembly.GetCustomAttribute<AssemblyTitleAttribute>()?.Title ?? "Sillage";
        Icon = Mark(SystemInformation.IconSize);
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(960, 620);
        var area = Screen.PrimaryScreen.WorkingArea;
        Size = new Size(Math.Min(area.Width, 1460), Math.Min(area.Height, 940));
        Controls.Add(view);
        tray.MouseClick += (_, e) => { if (e.Button == MouseButtons.Left) ShowWindow(); };
        tray.ContextMenuStrip = TrayMenu();
        refresh.Tick += (_, __) => Run("if (document.hidden) window.__backgroundRefresh?.()");
        tick.Tick += (_, __) => {
            tick.Stop();
            view.CoreWebView2.PostWebMessageAsJson(json.Serialize(new { siteTrafficTick = ticket }));
        };
        deadline.Tick += (_, __) => Fail("The local dashboard did not become ready in time.");
        FormClosing += (_, e) =>
            e.Cancel = !quitting && !failed && connected && e.CloseReason == CloseReason.UserClosing && StaysOpen();
        // Another app can still cancel a sign-out after FormClosing, so the
        // session ends only here.
        FormClosed += (_, e) => {
            if (exiting) return;
            exiting = true;
            tick.Dispose();
            refresh.Dispose();
            deadline.Dispose();
            listener?.Unregister(null);
            reopen?.Dispose();
            tray.ContextMenuStrip.Dispose();
            tray.Dispose();
            view.Dispose();
            try { requests?.Close(); } catch (IOException) { }
            // Windows ends this process once the handler returns. Let the engine
            // close the history first.
            if (e.CloseReason == CloseReason.WindowsShutDown) engine?.WaitForExit(4000);
        };
        Shown += Start;
    }

    static Icon Mark(Size size)
    {
        using (var file = typeof(Workbench).Assembly.GetManifestResourceStream("Sillage.ico"))
            return new Icon(file, size);
    }

    ContextMenuStrip TrayMenu()
    {
        var menu = new ContextMenuStrip();
        menu.Items.Add("Open Sillage", null, (_, __) => ShowWindow());
        pause.Click += (_, __) => Run("window.__pause()");
        menu.Items.Add(pause);
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Quit Sillage", null, (_, __) => BeginInvoke(new Action(() => { if (!dialog) Quit(); })));
        return menu;
    }

    void Quit()
    {
        quitting = true;
        Close();
    }

    async void Run(string script)
    {
        if (!connected || failed || exiting) return;
        try { await view.CoreWebView2.ExecuteScriptAsync(script); }
        catch (Exception error) when (error is COMException || error is InvalidOperationException) {
            /* The browser process ended. ProcessFailed reports it. */
        }
    }

    // Closing hides the window when the account chose to keep recording. The
    // first close asks. Signing out and shutting down always end the session.
    bool StaysOpen()
    {
        if (!settings.ContainsKey("onClose")) {
            if (dialog) return true;
            dialog = true;
            DialogResult answer;
            try {
                answer = MessageBox.Show(this, "Keep recording after you close the window?\n\n" +
                    "Sillage can stay in the notification area and keep recording. To stop, right-click its icon " +
                    "and choose Quit Sillage. You can change this in Settings.",
                    Text, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            } finally { dialog = false; }
            if (exiting || answer == DialogResult.Cancel) return true;
            Store("onClose", answer == DialogResult.Yes ? "keep" : "quit");
        }
        if (!Equals(settings["onClose"], "keep")) return false;
        selectingScan = false;
        if (connected) {
            try { requests.WriteLine("{\"action\":\"windowClosed\"}"); }
            catch (IOException) { Fail("The local engine is unavailable."); return true; }
            Run("window.__protectionClosed?.()");
        }
        // Hiding a form doesn't tell the web view inside it. Without this the
        // page would keep drawing charts that nobody can see.
        view.Visible = false;
        Hide();
        UpdateTray();
        return true;
    }

    void ShowWindow()
    {
        if (exiting) return;
        Show();
        view.Visible = true;
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        Activate();
        view.Focus();
        UpdateTray();
    }

    // A hidden window always leaves a visible sign that Sillage is recording.
    void UpdateTray()
    {
        bool rates = settings.TryGetValue("menuBar", out var on) && Equals(on, true);
        tray.Visible = rates || !Visible;
        refresh.Enabled = Visible || rates;
    }

    // Opening Sillage again shows the window that is already running.
    void Listen()
    {
        try { reopen = new EventWaitHandle(false, EventResetMode.AutoReset, Signal); }
        catch (UnauthorizedAccessException) { return; /* Another account in this session uses the name. */ }
        listener = ThreadPool.RegisterWaitForSingleObject(reopen, (_, __) => {
            try { BeginInvoke(new Action(ShowWindow)); }
            catch (InvalidOperationException) { /* The window has just closed. */ }
        }, null, Timeout.Infinite, false);
    }

    string Signal => verify ? ReopenSignal + ".Verify" : ReopenSignal;

    static bool ShowRunning(string name)
    {
        try {
            if (!EventWaitHandle.TryOpenExisting(name, EventWaitHandleRights.Modify, out var signal)) return false;
            using (signal) {
                AllowSetForegroundWindow(-1);
                return signal.Set();
            }
        } catch (UnauthorizedAccessException) { return false; }
    }

    [DllImport("user32.dll")]
    static extern bool AllowSetForegroundWindow(int process);

    void Fail(string reason)
    {
        if (exiting || failed) return;
        failed = true;
        deadline.Stop();
        if (connected) {
            try { requests.WriteLine("{\"action\":\"quit\"}"); }
            catch (IOException) { /* The engine has already stopped. */ }
        }
        result = 1;
        if (verify) Console.Error.WriteLine(reason);
        else {
            // Leave the web view alone. Its browser may be what failed.
            if (!Visible) { Show(); Activate(); }
            MessageBox.Show(this, reason, Text, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        Close();
    }

    async void Start(object sender, EventArgs args)
    {
        try {
            deadline.Start();
            string root = AppDomain.CurrentDomain.BaseDirectory;
            if (verify && !sampling) {
                // Exercise the real dialog's options without opening it.
                var picker = CreateScanDialog();
                try {
                    if ((picker.GetOptions() & ScanOptions) != ScanOptions ||
                        !IsScanFile(Path.Combine(root, "scope", "index.html")) ||
                        IsScanFile(root) || IsScanFile(@"\\example.invalid\share\file") ||
                        IsScanFile("relative") || IsScanFile(Path.Combine(root, "test:stream")))
                        throw new InvalidOperationException();
                } finally { Marshal.ReleaseComObject(picker); }
            }
            var command = new ProcessStartInfo {
                FileName = Path.Combine(root, "runtime", "python.exe"),
                Arguments = "-X utf8 -IB scope/windows_workbench.py " + (verify ? "--verify" : "--desktop"),
                WorkingDirectory = root,
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardInput = true, RedirectStandardOutput = true, StandardOutputEncoding = Utf8
            };
            engine = Process.Start(command);
            requests = new StreamWriter(engine.StandardInput.BaseStream, Utf8) { AutoFlush = true };
            replies = engine.StandardOutput;
            string ready = await replies.ReadLineAsync();
            if (exiting) return;
            if (ready == null) {
                Fail(engine.WaitForExit(1500) && engine.ExitCode == 73
                    ? "This account already has a Sillage workbench open."
                    : "Could not open Sillage's private folder. Check the installation and local permissions.");
                return;
            }
            folder = (string)json.Deserialize<Map>(ready)["folder"];
            if (!sampling) Listen();
            if (!verify) using (var key = Registry.CurrentUser.CreateSubKey(PrefKey)) {
                settings["menuBar"] = Equals(key.GetValue("menuBar"), 1);
                if (key.GetValue("onClose") is string choice && CloseModes.Contains(choice)) settings["onClose"] = choice;
                settings["appearance"] = key.GetValue("appearance", "system");
                var saved = key.GetValue("layout") as string;
                if (saved != null && saved.Length <= 1024) {
                    try { settings["layout"] = LayoutValue((Map)json.DeserializeObject(saved)); }
                    catch (ArgumentException) { key.DeleteValue("layout", false); }
                }
            }
            UpdateTray();
            var page = File.ReadAllBytes(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "scope", "index.html"));
            // Permit only the single inline script packed with the dashboard.
            var html = Utf8.GetString(page);
            int first = html.IndexOf("<script>", StringComparison.Ordinal) + 8;
            int last = html.IndexOf("</script>", StringComparison.Ordinal);
            if (first < 8 || last <= first) throw new InvalidDataException();
            string hash;
            using (var sha = SHA256.Create())
                hash = Convert.ToBase64String(sha.ComputeHash(Utf8.GetBytes(html.Substring(first, last - first))));
            var environment = await CoreWebView2Environment.CreateAsync(null, Path.Combine(folder, "WebView"));
            var options = environment.CreateCoreWebView2ControllerOptions();
            options.IsInPrivateModeEnabled = true;
            await view.EnsureCoreWebView2Async(environment, options);
            if (exiting) return;
            var core = view.CoreWebView2;
            var config = core.Settings;
            config.AreHostObjectsAllowed = false;
            config.AreDevToolsEnabled = false;
            config.AreDefaultContextMenusEnabled = false;
            config.AreBrowserAcceleratorKeysEnabled = false;
            config.IsStatusBarEnabled = false;
            config.IsPasswordAutosaveEnabled = false;
            config.IsGeneralAutofillEnabled = false;
            core.NewWindowRequested += (_, e) => e.Handled = true;
            core.DownloadStarting += (_, e) => e.Cancel = true;
            core.PermissionRequested += (_, e) => e.State = CoreWebView2PermissionState.Deny;
            core.FrameNavigationStarting += (_, e) => e.Cancel = true;
            core.NavigationStarting += (_, e) => {
                e.Cancel = navigated || e.Uri != Origin;
                if (!e.Cancel) navigated = true;
            };
            core.ProcessFailed += (_, e) => {
                if (e.ProcessFailedKind == CoreWebView2ProcessFailedKind.RenderProcessExited ||
                    e.ProcessFailedKind == CoreWebView2ProcessFailedKind.BrowserProcessExited)
                    Fail("The workbench closed unexpectedly. Reopen Sillage to resume monitoring.");
            };
            core.AddWebResourceRequestedFilter("*", CoreWebView2WebResourceContext.All);
            core.WebResourceRequested += (_, e) => {
                bool index = e.Request.Uri == Origin && e.Request.Method == "GET" &&
                             e.ResourceContext == CoreWebView2WebResourceContext.Document;
                string headers = "Content-Type: text/html; charset=utf-8\r\nCache-Control: no-store\r\n" +
                    "Content-Security-Policy: default-src 'none'; script-src 'sha256-" + hash + "'; " +
                    "style-src 'unsafe-inline'; font-src data:; img-src data:; base-uri 'none'; form-action 'none'";
                e.Response = index
                    ? environment.CreateWebResourceResponse(new MemoryStream(page, false), 200, "OK", headers)
                    : environment.CreateWebResourceResponse(null, 403, "Blocked", "");
            };
            core.WebMessageReceived += Receive;
            core.NavigationCompleted += async (_, e) => {
                if (!e.IsSuccess) Fail("The local dashboard did not load.");
                else if (sampling) await VerifySampling(core);
                else if (verify) await core.ExecuteScriptAsync(Verification);
            };
            result = verify ? 1 : 0;
            core.Navigate(Origin);
            await Deliver();
        } catch (Exception error) {
            Fail("Could not open the dashboard. Check Microsoft Edge WebView2 Runtime and the Sillage files. " +
                 error.GetType().Name + " " + error.HResult);
        }
    }

    async Task Deliver()
    {
        string message;
        while (!exiting && (message = await replies.ReadLineAsync()) != null) {
            if (exiting) return;
            // Responses can be large. Pass the engine's JSON through unchanged
            // and attach only the native settings. Never evaluate message text.
            view.CoreWebView2.PostWebMessageAsJson("{\"packet\":" + message +
                ",\"settings\":" + json.Serialize(settings) + "}");
        }
        if (!exiting) Fail("The local engine stopped responding. Reopen Sillage to resume.");
    }

    void Reply(int id, object data, string error = null)
    {
        view.CoreWebView2.PostWebMessageAsJson(json.Serialize(new { id, ok = error == null, data, error }));
    }

    void Receive(object sender, CoreWebView2WebMessageReceivedEventArgs message)
    {
        if (failed || exiting || message.Source != Origin || view.CoreWebView2.Source != Origin) return;
        int id = 0;
        try {
            string raw = message.WebMessageAsJson;
            if (raw.Length > 16 * MiB) return;
            var q = (Map)json.DeserializeObject(raw);
            if (!(q["id"] is int number) || number < 1 || !(q["action"] is string action)) return;
            id = number;
            if (q.Keys.Any(k => k.IndexOf("path", StringComparison.OrdinalIgnoreCase) >= 0))
                throw new ArgumentException();
            switch (action) {
                case "verified":
                    if (verify && !sampling) {
                        if (Equals(q["passed"], true)) { result = 0; Quit(); }
                        else Fail("Dashboard check failed at step " + (int)q["step"]);
                    }
                    return;
                case "covering" when verify && !sampling:
                    deadline.Stop();
                    deadline.Start();
                    view.Visible = false;
                    Reply(id, Visible && !tray.Visible);
                    return;
                case "closing" when verify && !sampling:
                    settings["onClose"] = "keep";
                    Close();
                    Reply(id, !Visible && tray.Visible && !refresh.Enabled);
                    return;
                case "reopening" when verify && !sampling:
                    Reply(id, ShowRunning(Signal));
                    return;
                case "siteTrafficTick":
                    tick.Stop();
                    ticket = id;
                    tick.Interval = Math.Min(60000, Math.Max(1000, (int)q["delay"]));
                    tick.Start();
                    return;
                case "icons": Reply(id, Icons(((System.Collections.IEnumerable)q["pids"]).Cast<object>())); return;
                case "copy":
                    Clipboard.SetText(Report(q, MiB));
                    Reply(id, true);
                    return;
                case "pickTrace":
                    var capture = PickCapture();
                    if (capture == null) { Reply(id, null); return; }
                    q = new Map { { "id", id }, { "action", action }, { "path", capture } };
                    break;
                case "pickScan":
                    if (q.Count != 2) throw new ArgumentException();
                    if (verify || !connected || dialog || !Visible || WindowState == FormWindowState.Minimized) {
                        Reply(id, null);
                        return;
                    }
                    // WebView2 callbacks cannot run nested modal message loops.
                    BeginInvoke(new Action(() => SelectScanFile(id)));
                    dialog = selectingScan = true;
                    return;
                case "scanStatus":
                case "cancelScan":
                    if (q.Count != 2) throw new ArgumentException();
                    if (action == "cancelScan") selectingScan = false;
                    break;
                case "saveReport": Reply(id, Export(q)); return;
                case "layout": Setting(id, action, LayoutValue((Map)q["layout"])); return;
                case "appearance":
                    if (!new[] { "light", "dark", "system" }.Contains(q["mode"])) throw new ArgumentException();
                    Setting(id, action, q["mode"]);
                    return;
                case "menuBar":
                    Setting(id, action, (bool)q["enabled"]);
                    UpdateTray();
                    return;
                case "onClose":
                    if (!CloseModes.Contains(q["mode"])) throw new ArgumentException();
                    Setting(id, action, q["mode"]);
                    return;
                case "trayText":
                    if (q["text"] is string text && text.Length <= 63) tray.Text = text;
                    pause.Text = Equals(q["live"], false) ? "Resume monitoring" : "Pause monitoring";
                    return;
                case "showBrave":
                    string directory = Path.Combine(folder, "BraveSource");
                    bool ready = File.Exists(Path.Combine(directory, "manifest.json"));
                    if (ready && !verify) Process.Start(new ProcessStartInfo {
                        FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"),
                        Arguments = "\"" + directory + "\"", UseShellExecute = false
                    });
                    Reply(id, ready);
                    return;
                case "braveLink":
                    if (!ConfirmLink((bool)q["enabled"])) { Reply(id, false); return; }
                    break;
            }
            if (!Actions.Contains(action) || raw.Length > MiB) throw new ArgumentException();
            if (!connected) {
                if (action != "snapshot") throw new ArgumentException();
                requests.WriteLine("start");
                connected = true;
                if (!verify) deadline.Stop();
            }
            requests.WriteLine(json.Serialize(q));
        } catch (Exception error) {
            if (error is IOException && !dialog && !exiting && !requests.BaseStream.CanWrite)
                Fail("The local engine is unavailable.");
            else if (id > 0) Reply(id, null, "Windows could not complete that action.");
        }
    }

    static string Report(Map q, int max)
    {
        string text = (string)q["text"];
        if (String.IsNullOrEmpty(text) || text.Contains('\0') || Utf8.GetByteCount(text) > max)
            throw new ArgumentException();
        return text;
    }

    string PickCapture()
    {
        if (dialog || verify || !connected) return null;
        using (var picker = new OpenFileDialog {
            Title = "Open capture", Filter = "Packet captures|*.pcap;*.pcapng",
            RestoreDirectory = true, DereferenceLinks = false, CheckFileExists = true
        }) {
            dialog = true;
            try { return picker.ShowDialog(this) == DialogResult.OK ? picker.FileName : null; }
            finally { dialog = false; }
        }
    }

    // .NET Framework's OpenFileDialog cannot opt out of Recent Items. Use
    // the system's FileOpenDialog directly. Keep the COM slots in SDK order.
    [ComImport, Guid("DC1C5A9C-E88A-4DDE-A5A1-60F82A20AEF7")]
    class FileOpenDialog { }

    [ComImport, Guid("42F85136-DB7E-439C-85F1-E4075D135FC8"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IFileDialog
    {
        [PreserveSig] int Show(IntPtr owner);
        void SetFileTypes(uint count, IntPtr filters);
        void SetFileTypeIndex(uint index);
        uint GetFileTypeIndex();
        uint Advise(IntPtr events);
        void Unadvise(uint cookie);
        void SetOptions(uint options);
        uint GetOptions();
        void SetDefaultFolder(IShellItem item);
        void SetFolder(IShellItem item);
        IShellItem GetFolder();
        IShellItem GetCurrentSelection();
        void SetFileName([MarshalAs(UnmanagedType.LPWStr)] string name);
        [return: MarshalAs(UnmanagedType.LPWStr)] string GetFileName();
        void SetTitle([MarshalAs(UnmanagedType.LPWStr)] string title);
        void SetOkButtonLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        void SetFileNameLabel([MarshalAs(UnmanagedType.LPWStr)] string label);
        IShellItem GetResult();
    }

    [ComImport, Guid("43826D1E-E718-42EE-BC55-A1E261C37BFE"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    interface IShellItem
    {
        IntPtr BindToHandler(IntPtr context, ref Guid handler, ref Guid iid);
        IShellItem GetParent();
        [return: MarshalAs(UnmanagedType.LPWStr)] string GetDisplayName(uint kind);
    }

    const uint NoChangeDir = 0x8, ForceFileSystem = 0x40, PathMustExist = 0x800, FileMustExist = 0x1000,
        NoDereferenceLinks = 0x100000, OkButtonNeedsInteraction = 0x200000, DontAddToRecent = 0x2000000;
    const uint ScanOptions = NoChangeDir | ForceFileSystem | PathMustExist | FileMustExist |
                             NoDereferenceLinks | OkButtonNeedsInteraction | DontAddToRecent;

    static IFileDialog CreateScanDialog()
    {
        var picker = (IFileDialog)new FileOpenDialog();
        try {
            picker.SetOptions(ScanOptions);
            picker.SetTitle("Check a local file with ClamAV");
            picker.SetOkButtonLabel("Check file");
            return picker;
        } catch {
            Marshal.ReleaseComObject(picker);
            throw;
        }
    }

    static bool IsScanFile(string path)
    {
        // Exclude UNC/device names, streams and mapped drives before asking
        // the filesystem for attributes. Check parents before their children.
        if (String.IsNullOrEmpty(path) || path.Length < 4 || path[1] != ':' || path[2] != '\\' ||
            path.IndexOf(':', 2) >= 0 || path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ||
            Path.GetFullPath(path) != path || new DriveInfo(path).DriveType != DriveType.Fixed) return false;
        const FileAttributes RecallOnOpen = (FileAttributes)0x40000, RecallOnDataAccess = (FileAttributes)0x400000;
        const FileAttributes skip = FileAttributes.ReparsePoint | FileAttributes.Offline | FileAttributes.Device |
                                    RecallOnOpen | RecallOnDataAccess;
        for (int end = path.IndexOf('\\', 3); end >= 0; end = path.IndexOf('\\', end + 1)) {
            if ((File.GetAttributes(path.Substring(0, end)) & skip) != 0) return false;
        }
        return (File.GetAttributes(path) & (skip | FileAttributes.Directory)) == 0;
    }

    void SelectScanFile(int id)
    {
        const int Cancelled = unchecked((int)0x800704C7);
        const uint FileSystemPath = 0x80058000;
        IFileDialog picker = null;
        IShellItem item = null;
        try {
            if (failed || exiting) return;
            if (!selectingScan || !Visible || WindowState == FormWindowState.Minimized) { Reply(id, null); return; }
            picker = CreateScanDialog();
            int result = picker.Show(Handle);
            if (failed || exiting) return;
            if (!selectingScan || !Visible || result == Cancelled) { Reply(id, null); return; }
            Marshal.ThrowExceptionForHR(result);
            item = picker.GetResult();
            string path = item.GetDisplayName(FileSystemPath);
            if (!IsScanFile(path)) {
                Reply(id, new { state = "incomplete", reason = "invalid_file" });
                return;
            }
            requests.WriteLine(json.Serialize(new { id, action = "pickScan", path }));
        } catch (Exception) {
            if (!failed && !exiting) Reply(id, null, "Windows could not select a local file.");
        } finally {
            if (item != null) Marshal.ReleaseComObject(item);
            if (picker != null) Marshal.ReleaseComObject(picker);
            dialog = selectingScan = false;
        }
    }

    bool Export(Map q)
    {
        var text = Report(q, 8 * MiB);
        string ext = q.TryGetValue("format", out var kind) ? (string)kind : (text.Contains('\t') ? "tsv" : "csv");
        if (dialog || (ext != "csv" && ext != "tsv")) throw new ArgumentException();
        using (var picker = new SaveFileDialog { Filter = ext.ToUpperInvariant() + "|*." + ext,
                 FileName = "Sillage." + ext, RestoreDirectory = true, OverwritePrompt = true }) {
            dialog = true;
            try {
                if (picker.ShowDialog(this) != DialogResult.OK) return false;
                if (!String.Equals(Path.GetExtension(picker.FileName), "." + ext, StringComparison.OrdinalIgnoreCase))
                    throw new ArgumentException();
                File.WriteAllText(picker.FileName, text, Utf8);
                return true;
            } finally { dialog = false; }
        }
    }

    bool ConfirmLink(bool enable)
    {
        if (dialog || verify) return false;
        dialog = true;
        try {
            string explanation = enable
                ? "Register Site Inspector for this account? You choose where to load the extension and grant site access. " +
                  "While monitoring, Sillage can save hostnames, initiators, extension IDs, addresses, ports, times and " +
                  "connection warnings up to your history limit. Optional Precision adds response sizes and random profile " +
                  "and tab labels. Private windows are excluded from the extension. Socket monitoring covers the whole browser."
                : "Remove the local registrations and erase browser matches, measurements, checks and their alerts? " +
                  "Remove the extension separately in each browser.";
            return MessageBox.Show(this, explanation, "Site Inspector", MessageBoxButtons.OKCancel,
                MessageBoxIcon.Information, MessageBoxDefaultButton.Button2) == DialogResult.OK;
        } finally { dialog = false; }
    }

    void Setting(int id, string key, object value)
    {
        Store(key, value);
        Reply(id, value);
    }

    void Store(string key, object value)
    {
        if (!verify) using (var prefs = Registry.CurrentUser.CreateSubKey(PrefKey)) {
            if (value is bool flag) prefs.SetValue(key, flag ? 1 : 0);
            else prefs.SetValue(key, value as string ?? json.Serialize(value));
        }
        settings[key] = value;
    }

    static Map LayoutValue(Map data)
    {
        if (data != null && data.Count == 6 && data.TryGetValue("tracks", out var list) &&
            list is System.Collections.IList items && items.Count >= 1 && items.Count <= 4 &&
            items.Cast<object>().Distinct().Count() == items.Count &&
            items.Cast<object>().All(t => new[] { "down", "up", "cpu", "peers" }.Contains(t)) &&
            data.TryGetValue("split", out var s) && s is int split && split >= 23 && split <= 52 &&
            data.TryGetValue("height", out var h) && h is int height && height >= 120 && height <= 620 &&
            data.TryGetValue("pane", out var pane) && new[] { "selection", "alerts", "system", "hidden" }.Contains(pane) &&
            data.TryGetValue("project", out var project) && new[] { "mesh", "flat" }.Contains(project) &&
            data.TryGetValue("dense", out var dense) && dense is bool) return data;
        throw new ArgumentException();
    }

    static Map Icons(IEnumerable<object> pids)
    {
        var icons = new Map();
        foreach (var pid in pids.OfType<int>().Where(p => p > 0).Distinct().Take(40)) {
            try {
                using (var process = Process.GetProcessById(pid)) {
                    var path = process.MainModule.FileName;
                    if (path.StartsWith(@"\\") || new DriveInfo(path).DriveType != DriveType.Fixed) continue;
                    using (var icon = Icon.ExtractAssociatedIcon(path))
                    using (var bitmap = icon.ToBitmap())
                    using (var stream = new MemoryStream()) {
                        bitmap.Save(stream, System.Drawing.Imaging.ImageFormat.Png);
                        icons[pid.ToString()] = "data:image/png;base64," + Convert.ToBase64String(stream.ToArray());
                    }
                }
            } catch (Exception) { /* Protected or exited process. The text label remains. */ }
        }
        return icons;
    }

    // Never poll the page during the load. That could wake WebView2 and
    // mask a stalled sampler. Only the disposable copy includes watchGraph.
    async Task VerifySampling(CoreWebView2 core)
    {
        try {
            bool populated = Environment.GetEnvironmentVariable("SILLAGE_POPULATED_HISTORY") == "1";
            if (populated) deadline.Interval = 110000; // Seed seven days before the first reading.
            const string ready = "!!(S?.live && !S.menuBar && S.sample?.elapsed > 0)";
            while (!exiting && await core.ExecuteScriptAsync(ready) != "true")
                await Task.Delay(250);
            if (exiting) return;
            deadline.Stop();
            WindowState = FormWindowState.Minimized;
            bool Minimized() => Visible && WindowState == FormWindowState.Minimized && !tray.Visible;
            bool interrupted = !Minimized();
            Resize += (_, __) => interrupted |= !Minimized();
            VisibleChanged += (_, __) => interrupted |= !Minimized();
            if (populated && await core.ExecuteScriptAsync("window.watchGraph()") != "true") {
                Fail("Could not observe the minimized graph.");
                return;
            }
            var timer = Stopwatch.StartNew();
            string finished = Path.Combine(folder, "finished");
            if (!interrupted)
                using (File.Open(Path.Combine(folder, "minimized"), FileMode.CreateNew)) { }
            while (!exiting && !interrupted && Minimized()) {
                if (timer.Elapsed >= TimeSpan.FromMinutes(7)) {
                    Fail("Timed out waiting for the sampling check.");
                    return;
                }
                if (File.Exists(finished)) {
                    if (timer.Elapsed < TimeSpan.FromMinutes(5)) {
                        Fail("The sampling check ended early.");
                        return;
                    }
                    if (populated) {
                        string frames = await core.ExecuteScriptAsync("window.endGraphCheck()?.frames");
                        if (interrupted || !Minimized() || frames == "null") {
                            Fail("The minimized graph check failed.");
                            return;
                        }
                        // The verify child deletes its own profile on exit.
                        // Keep only aggregate rates in the driver's temporary folder.
                        using (var output = new FileStream(Path.Combine(Path.GetTempPath(), "graph.json"),
                                                           FileMode.CreateNew, FileAccess.Write))
                        using (var writer = new StreamWriter(output, Utf8)) writer.Write(frames);
                    }
                    result = 0;
                    Quit();
                    return;
                }
                await Task.Delay(500);
            }
            Fail("The workbench must stay minimized with tray rates off.");
        } catch (Exception error) {
            Fail("Could not verify minimized sampling. " + error.GetType().Name);
        }
    }

    // Invoked only by the disposable --verify session. Report a step number
    // rather than returning the contents of the runner's live dashboard.
    const string Verification = @"(async () => {
      let step = 0;
      const until = async (test, attempts = 160) => {
        step++;
        for (let i = 0; i < attempts; i++) {
          if (test()) return;
          await new Promise(resolve => setTimeout(resolve, 100));
        }
        throw Error();
      };
      let passed = false;
      try {
        await until(() => S?.sample?.processes.length && S.sample.sources.udpRates);
        for (const name of ['apps', 'flows', 'links', 'history', 'settings']) {
          go(name);
          await until(() => view === name && el('scroll').innerText.length > 20);
          if (name === 'history') await until(() => !!historyData);
        }
        await until(() => windowsHost && el('braveSetup') && !S.brave.enabled);
        step++;
        if (!el('snapshotCount') || S.alertSnapshots.mode !== 'totals') throw Error();
        const off = await request('alertSnapshots', {mode: 'off'});
        if (off.alertSnapshots.mode !== 'off' || off.alertSnapshots.count !== 0) throw Error();
        step++;
        const stored = await request('layout', {layout: defaultLayout});
        if (stored.split !== defaultLayout.split) throw Error();
        const forbidden = await request('snapshot', {path: 'blocked'}).then(() => false, () => true);
        if (!forbidden) throw Error();
        step++;
        await request('appearance', {mode: 'dark'});
        step++;
        await request('history', {view:'connections'});
        el('siteTraffic').click();
        await until(() => !!el('stModes'));
        el('stModes').querySelector('[data-val=measured]').click();
        await until(() => !!document.querySelector('.msOverview'));
        step++;
        await request('tabTraffic');
        // A stale graph must reach the engine, which rejects it without
        // selecting another site or disclosing any of the runner's data.
        const expired = await request('spikeDetail', {revision:'expired', t:1})
            .then(() => false, error => error.message.includes('graph has expired'));
        if (!expired) throw Error();
        // An unknown alert revision must reach the packaged engine and
        // fail before any connection to a local model is attempted.
        step++;
        const stale = await request('investigator', {op:'start', revision:'0'.repeat(32)})
            .then(() => false, error => error.message.includes('alert has expired'));
        if (!stale) throw Error();
        const access = await request('agentAccess', {op:'status'});
        if (access.enabled || access.pending.length || access.grants.length) throw Error();
        step++;
        for (const action of ['pickScan', 'scanStatus', 'cancelScan']) {
          for (const data of [{path:'blocked'}, {options:{target:'blocked'}}]) {
            if (await request(action, data).then(() => true, () => false)) throw Error();
          }
        }
        if (await request('pickScan') !== null) throw Error();
        if (!['idle','unavailable'].includes((await request('scanStatus')).state)) throw Error();
        if (!(await request('cancelScan')).state) throw Error();
        go('lab');
        await until(() => el('scroll').querySelector('[data-act=sample]:enabled'));
        step++;
        if (await request('pickTrace', {path:'blocked'}).then(() => true, () => false)) throw Error();
        if (await request('pickTrace') !== null) throw Error();
        el('scroll').querySelector('[data-act=sample]').click();
        await until(() => !labBusy && lab?.packets === 12 && lab?.flows.length === 2, 450);
        const full = S.tools.wireshark && S.tools.zeek;
        if (lab.engine !== (full ? 'zeek' : 'builtin')) throw Error();
        if (!el('scroll').innerText.includes(full ? 'Wireshark and Zeek' : 'Built-in reader')) throw Error();
        for (const tab of ['dns', 'http']) {
          el('scroll').querySelector('[data-act=labTab][data-val=' + tab + ']').click();
          await until(() => labTab === tab && el('scroll').innerText.includes('hello.example'));
        }
        // Hide the WebView with the window still open and tray rates off.
        // Watch the rendered time axis advance twice without requesting data.
        go('overview');
        step++;
        if (S.menuBar || !await request('covering')) throw Error();
        const graph = await request('liveGraph');
        if (graph.epoch !== S.epoch || !graph.points.length || !graph.points.every(p => Number.isFinite(p.t))) throw Error();
        const axis = () => Array.from(document.querySelectorAll('#sharedPlot svg text')).at(-1)?.textContent;
        await until(() => document.hidden && !reading && axis());
        for (let i = 0; i < 2; i++) {
          const previous = axis();
          await until(() => document.hidden && axis() && axis() !== previous);
        }
        if (!await request('reopening')) throw Error();
        await until(() => !document.hidden);
        // Closing hides the window and recording goes on. Opening Sillage
        // again shows the same window.
        go('protection');
        await until(() => !!el('scanControls')?.firstElementChild);
        step++;
        if (!await request('closing')) throw Error();
        await until(() => document.hidden);
        await until(() => view === 'overview' && !el('scanControls'));
        const hidden = await request('snapshot');
        if (hidden.onClose !== 'keep') throw Error();
        let later = hidden;
        for (let i = 0; i < 20 && later.sample.ts <= hidden.sample.ts; i++) {
          await new Promise(resolve => setTimeout(resolve, 1000));
          later = await request('snapshot');
        }
        step++;
        if (later.sample.ts <= hidden.sample.ts || !await request('reopening')) throw Error();
        await until(() => !document.hidden);
        const paused = await request('pause');
        const cleared = await request('clear');
        const resumed = await request('resume');
        passed = !paused.live && !cleared.live && resumed.live;
      } finally { chrome.webview.postMessage({id: 1, action:'verified', passed, step}); }
    })()";
}
