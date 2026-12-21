// A binary stdio relay for Chromium. The running workbench verifies the client
// process and its parent, decodes messages and owns all access to history.
using System;
using System.IO;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.RegularExpressions;
using System.Threading;

internal static class SiteInspector
{
    private const string Origin = "chrome-extension://mcfgfbcobllidefogjblgbkkjbemmnen/";

    private static void CopyFrames(Stream source, Stream target, int limit, bool once = false)
    {
        var input = new BinaryReader(source);
        var output = new BinaryWriter(target);
        while (true)
        {
            int length = input.ReadInt32();
            if (length < 1 || length > limit) throw new IOException();
            byte[] payload = input.ReadBytes(length);
            if (payload.Length != length) throw new EndOfStreamException();
            output.Write(length);
            output.Write(payload);
            output.Flush();
            if (once) return;
        }
    }

    private static void Main(string[] args)
    {
        if (args.Length == 0 || args[0] != Origin) return;
        try
        {
            string path = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "receiver");
            if (new FileInfo(path).Length != 40) return;
            string name = File.ReadAllText(path);
            if (!Regex.IsMatch(name, @"\Asillage-[0-9a-f]{32}\z")) return;
            using (var host = new NamedPipeClientStream(".", name, PipeDirection.InOut,
                       PipeOptions.Asynchronous, TokenImpersonationLevel.Anonymous))
            {
                host.Connect(1500);
                var owner = host.GetAccessControl().GetOwner(typeof(SecurityIdentifier));
                if (!WindowsIdentity.GetCurrent().User.Equals(owner)) return;
                // Wait for the verified parent's READY before reading any
                // browser input. Rejected sessions never create an input thread.
                var output = Console.OpenStandardOutput();
                CopyFrames(host, output, 4, true);
                // EOF on either side must terminate the relay, even on an idle tab.
                var reader = new Thread(() => {
                    try { CopyFrames(Console.OpenStandardInput(), host, 65536); }
                    catch (IOException) {}
                    finally { Environment.Exit(0); }
                });
                reader.IsBackground = true;
                reader.Start();
                CopyFrames(host, output, 131072);
            }
        }
        catch (IOException) {}
        catch (TimeoutException) {}
        catch (UnauthorizedAccessException) {}
    }
}
