using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Web;
using EveConsole.Export;

// Test-only executable. All SSO and ESI traffic is intercepted in this process.
// The browser callback still crosses the real loopback socket and the launcher starts a real child process.
sealed class Scenario : HttpMessageHandler
{
    readonly RSA key = RSA.Create(2048);
    readonly string mode = Environment.GetEnvironmentVariable("SHARPER_RETAIL_TEST") ?? "complete";
    string client = "", challenge = "", scopes = "";
    internal Task Callback { get; private set; } = Task.CompletedTask;

    static string Encode(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+','-').Replace('/','_');
    static void Check(bool success, string why) { if (!success) throw new InvalidDataException(why); }
    internal void Browser(Uri url)
    {
        var q = HttpUtility.ParseQueryString(url.Query);
        client = q["client_id"]!; challenge = q["code_challenge"]!; scopes = q["scope"]!;
        Check(url.Host == "login.eveonline.com" && q["code_challenge_method"] == "S256" && scopes.Split(' ').All(s => s.Contains(".read_")), "Authorization request");
        if (mode == "wait") return;
        Callback = Task.Run(async () => {
            using var browser = new HttpClient(new HttpClientHandler { UseProxy = false });
            string callback = q["redirect_uri"]!;
            var wrong = await browser.GetAsync(callback + "?state=incorrect&code=fixture-code");
            Check(wrong.StatusCode == HttpStatusCode.BadRequest, "Wrong state accepted");
            var query = mode == "cancel" ? "&error=access_denied" : "&code=fixture-code";
            var result = await browser.GetAsync(callback + "?state=" + q["state"] + query);
            Check(result.IsSuccessStatusCode, "Callback failed");
        });
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
    {
        var uri = req.RequestUri!;
        static HttpResponseMessage Reply(object data) => new(HttpStatusCode.OK) { Content = JsonContent.Create(data) };
        if (uri.Host == "login.eveonline.com") {
            if (uri.AbsolutePath.Contains("well-known")) return Reply(new { jwks_uri = "https://login.eveonline.com/test-keys" });
            if (uri.AbsolutePath == "/test-keys") {
                var p = key.ExportParameters(false);
                return Reply(new { keys = new[] { new { kty = "RSA", kid = "fixture", n = Encode(p.Modulus!), e = Encode(p.Exponent!) } } });
            }
            Check(uri.AbsolutePath == "/v2/oauth/token", "Unknown SSO path");
            var form = HttpUtility.ParseQueryString(await req.Content!.ReadAsStringAsync(ct));
            Check(form["code"] == "fixture-code" && form["client_id"] == client &&
                Encode(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"]!))) == challenge, "PKCE exchange");
            var header = Encode(JsonSerializer.SerializeToUtf8Bytes(new { kid = "fixture", alg = "RS256" }));
            var claims = Encode(JsonSerializer.SerializeToUtf8Bytes(new { iss = "login.eveonline.com", aud = new[] {client,"EVE Online"},
                exp = DateTimeOffset.UtcNow.AddMinutes(15).ToUnixTimeSeconds(), sub = "CHARACTER:EVE:12345678", name = "Fixture Pilot", scp = scopes.Split(' ') }));
            var payload = header + "." + claims;
            var sig = key.SignData(Encoding.ASCII.GetBytes(payload), HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            return Reply(new { access_token = payload + "." + Encode(sig), refresh_token = "fixture-refresh-private", expires_in = 1200 });
        }
        Check(uri.Host == "esi.evetech.net" && req.Headers.Authorization?.Scheme == "Bearer", "Unapproved HTTP destination");
        string route = uri.AbsolutePath.Split("/12345678/")[1].TrimEnd('/');
        if (route == "assets") {
            bool second = uri.Query.Contains("page=2");
            if (mode == "partial" && second) return new(HttpStatusCode.Forbidden);
            var response = Reply(new[] { new { item_id = second ? 902 : 901, location_id = second ? 901 : 6000, type_id = 123,
                location_flag = "Hangar", location_type = "item", quantity = 1, is_singleton = true } });
            response.Headers.Add("X-Pages","2"); return response;
        }
        return route switch {
            "" => Reply(new { name = "Fixture Pilot" }),
            "wallet" => Reply(42.75m),
            "skills" => Reply(new { total_sp = 250, unallocated_sp = 12, skills = new[] { new { skill_id = 3300, trained_skill_level = 1, active_skill_level = 1, skillpoints_in_skill = 250 } } }),
            "implants" => Reply(new[] { 777 }),
            "blueprints" => Reply(new[] { new { item_id = 902, type_id = 123, quantity = -2, runs = 3, material_efficiency = 5, time_efficiency = 8 } }),
            _ => Reply(Array.Empty<object>())
        };
    }
    protected override void Dispose(bool disposing) { if (disposing) key.Dispose(); base.Dispose(disposing); }
    static async Task<int> Main(string[] args)
    {
        using var scenario = new Scenario();
        using var http = new HttpClient(scenario);
        var result = await Program.Run(args, http, scenario.Browser);
        await scenario.Callback;
        return result;
    }
}
