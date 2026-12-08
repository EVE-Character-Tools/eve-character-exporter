// Adapted from EVE Console v0.9.19, Auth/EsiAuthService.cs (GPLv3).
// Modified 2026-12-08 for a single-session export and a loopback-only listener.
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using EveConsole.Auth;

namespace EveConsole.Export;

internal sealed record AuthorizedPilot(long Id, string Name, string AccessToken);

internal static class SignIn
{
    const string Sso = "https://login.eveonline.com";
    static byte[] Decode(string value) => Convert.FromBase64String(value.Replace('-', '+').Replace('_', '/').PadRight((value.Length + 3) / 4 * 4, '='));

    internal static async Task<string> ReadCallback(TcpListener listener, Uri callback, string state, CancellationToken token)
    {
        while (true) {
            using var connection = await listener.AcceptTcpClientAsync(token);
            using var stream = connection.GetStream();
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(4));
            try {
                var bytes = new byte[8192];
                int used = 0;
                string headers = "";
                while (used < bytes.Length && !headers.Contains("\r\n\r\n", StringComparison.Ordinal)) {
                    int count = await stream.ReadAsync(bytes.AsMemory(used), deadline.Token);
                    if (count == 0) break;
                    used += count;
                    headers = Encoding.ASCII.GetString(bytes, 0, used);
                }
                var request = headers.Split("\r\n", 2)[0].Split(' ');
                bool accepted = false, denied = false;
                string? code = null;
                if (headers.Contains("\r\n\r\n", StringComparison.Ordinal) && request is ["GET", var path, _] &&
                    path.StartsWith('/') && Uri.TryCreate(callback, path, out var location) &&
                    location.Authority == callback.Authority && location.AbsolutePath == callback.AbsolutePath) {
                    var query = HttpUtility.ParseQueryString(location.Query);
                    if (query["state"] == state) {
                        code = query["code"];
                        denied = !string.IsNullOrEmpty(query["error"]);
                        accepted = denied || !string.IsNullOrEmpty(code);
                    }
                }
                string message = !accepted ? "This request does not match the current sign-in." :
                    denied ? "Sign-in cancelled. Return to the launcher." : "Sign-in received. You can close this tab and return to your launcher.";
                var reply = Encoding.ASCII.GetBytes($"HTTP/1.1 {(accepted ? "200 OK" : "400 Bad Request")}\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {message.Length}\r\n\r\n{message}");
                await stream.WriteAsync(reply, deadline.Token);
                if (denied) throw new OperationCanceledException();
                if (accepted) return code!;
            }
            catch (OperationCanceledException) when (!token.IsCancellationRequested && deadline.IsCancellationRequested) { }
            catch (IOException) when (!token.IsCancellationRequested) { }
        }
    }

    internal static async Task<AuthorizedPilot> Validate(HttpClient http, string access, string client, CancellationToken token)
    {
        var parts = access.Split('.');
        if (parts.Length != 3) throw new ExportError("EVE returned an invalid sign-in token.");
        using var header = JsonDocument.Parse(Decode(parts[0]));
        var kid = header.RootElement.GetProperty("kid").GetString();
        if (header.RootElement.GetProperty("alg").GetString() != "RS256") throw new ExportError("Unsupported EVE token signature.");
        var metadata = await http.GetFromJsonAsync<JsonElement>(Sso + "/.well-known/oauth-authorization-server", token);
        var keyUrl = new Uri(metadata.GetProperty("jwks_uri").GetString()!);
        if (keyUrl.Scheme != "https" || keyUrl.Host != "login.eveonline.com") throw new ExportError("Unexpected EVE signing-key service.");
        var keys = await http.GetFromJsonAsync<JsonElement>(keyUrl, token);
        var key = keys.GetProperty("keys").EnumerateArray().Single(k => k.GetProperty("kid").GetString() == kid && k.GetProperty("kty").GetString() == "RSA");
        using var rsa = RSA.Create();
        rsa.ImportParameters(new RSAParameters { Modulus = Decode(key.GetProperty("n").GetString()!), Exponent = Decode(key.GetProperty("e").GetString()!) });
        if (!rsa.VerifyData(Encoding.ASCII.GetBytes(parts[0] + "." + parts[1]), Decode(parts[2]), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
            throw new ExportError("EVE token signature verification failed.");
        using var claims = JsonDocument.Parse(Decode(parts[1]));
        var data = claims.RootElement;
        var audience = data.GetProperty("aud").EnumerateArray().Select(e => e.GetString()).ToArray();
        if (data.GetProperty("iss").GetString()?.TrimEnd('/') is not ("login.eveonline.com" or Sso) ||
            !audience.Contains(client) || !audience.Contains("EVE Online") ||
            data.GetProperty("exp").GetInt64() <= DateTimeOffset.UtcNow.ToUnixTimeSeconds() ||
            !data.GetProperty("sub").GetString()!.StartsWith("CHARACTER:EVE:", StringComparison.Ordinal))
            throw new ExportError("EVE token identity, audience or expiry did not match.");
        long id = JwtHelper.GetCharacterId(access);
        string? name = data.GetProperty("name").GetString();
        if (id <= 0 || string.IsNullOrWhiteSpace(name)) throw new ExportError("Missing EVE character identity.");
        return new(id, name, access);
    }
}
