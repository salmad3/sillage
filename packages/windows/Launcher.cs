// The console command "sillage". Windows prefers .com to .exe, so it can share a
// name with the desktop app. A batch file would parse the arguments a second
// time and could run part of one as a command. This passes the text on unread.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;

static class Launcher
{
    const int NoCapture = 125;

    static int Main()
    {
        // Ctrl-C reaches the recorded command, which decides what to do.
        Console.CancelKeyPress += (sender, e) => e.Cancel = true;
        string root = AppDomain.CurrentDomain.BaseDirectory;
        string script = Path.Combine(root, @"scope\run_cli.py");
        var start = new ProcessStartInfo(Path.Combine(root, @"runtime\python.exe"),
            "-X utf8 -IB \"" + script + "\" " + Arguments(Environment.CommandLine));
        start.UseShellExecute = false;
        try
        {
            using (Process recorder = Process.Start(start))
            {
                recorder.WaitForExit();
                return recorder.ExitCode;
            }
        }
        catch (Win32Exception)
        {
            Console.Error.WriteLine("sillage: Some files are missing. Extract the whole Sillage ZIP again.");
            return NoCapture;
        }
    }

    // Drop the program's own name, which can be quoted and contain spaces.
    static string Arguments(string line)
    {
        int end = 0;
        bool quoted = false;
        while (end < line.Length && (quoted || !char.IsWhiteSpace(line[end])))
        {
            if (line[end] == '"') quoted = !quoted;
            end++;
        }
        return line.Substring(end).TrimStart();
    }
}
