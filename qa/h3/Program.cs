using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Server.Kestrel.Core;

// Isolated browser tests pin this one short-lived key. Never install a root.
using var key = RSA.Create(2048);
var request = new CertificateRequest("CN=meter.example", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var names = new SubjectAlternativeNameBuilder();
names.AddDnsName("meter.example");
request.CertificateExtensions.Add(names.Build());
request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
var now = DateTimeOffset.UtcNow;
using var issued = request.CreateSelfSigned(now.AddMinutes(-5), now.AddHours(1));
// Schannel needs a key container. Import in memory without PersistKeySet
// so disposal releases the temporary key. No PFX is written to disk.
using var certificate = X509CertificateLoader.LoadPkcs12(issued.Export(X509ContentType.Pfx), null);
var pin = Convert.ToBase64String(SHA256.HashData(key.ExportSubjectPublicKeyInfo()));

var builder = WebApplication.CreateBuilder();
builder.Configuration.Sources.Clear();
builder.Logging.ClearProviders();
builder.WebHost.ConfigureKestrel(options =>
{
    options.Listen(IPAddress.Loopback, 0, endpoint =>
    {
        endpoint.Protocols = HttpProtocols.Http3;
        endpoint.UseHttps(certificate);
    });
});
await using var app = builder.Build();
app.Use(async (context, next) =>
{
    context.Response.Headers.CacheControl = "no-store";
    await next(context);
});
app.MapGet("/fixture", () => Results.Content(
    "<!doctype html><title>Meter</title><link rel=icon href=\"data:,\">", "text/html"));
app.MapGet("/single", () => Results.Bytes(new byte[8192]));

// Compare the multiplexed connection across the first pair, in either order.
// Only the result crosses stdout. Never log connection IDs or request URLs.
var gate = new object();
var first = new Dictionary<string, string>();
foreach (var (path, size) in new[] { ("/small", 4096), ("/large", 32768) })
{
    app.MapGet(path, (HttpContext context) =>
    {
        lock (gate)
        {
            if (first.TryAdd(path, context.Connection.Id) && first.Count == 2)
            {
                var shared = first["/small"] == first["/large"];
                Console.WriteLine(JsonSerializer.Serialize(new { shared }));
            }
        }
        return Results.Bytes(new byte[size]);
    });
}

await app.StartAsync();
var port = new Uri(app.Urls.Single()).Port;
Console.WriteLine(JsonSerializer.Serialize(new { port, pin }));
while (Console.ReadLine() is not null) { }
await app.StopAsync(TimeSpan.FromSeconds(5));
