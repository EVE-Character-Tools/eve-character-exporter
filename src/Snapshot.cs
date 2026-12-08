using System.IO.Compression;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace EveConsole.Export;

internal static class Snapshot
{
    sealed record Section(string Name, string Route, string? Scope = null);
    static readonly Section[] Sections = [
        new("public", ""), new("portrait", "portrait/"), new("corporation_history", "corporationhistory/"),
        new("skills", "skills/", "skills.read_skills"), new("attributes", "attributes/", "skills.read_skills"),
        new("skillqueue", "skillqueue/", "skills.read_skillqueue"), new("wallet", "wallet/", "wallet.read_character_wallet"),
        new("assets", "assets/", "assets.read_assets"), new("blueprints", "blueprints/", "characters.read_blueprints"),
        new("implants", "implants/", "clones.read_implants"), new("clones", "clones/", "clones.read_clones"),
        new("fittings", "fittings/", "fittings.read_fittings"), new("location", "location/", "location.read_location"),
        new("ship", "ship/", "location.read_ship_type"), new("loyalty_points", "loyalty/points/", "characters.read_loyalty"),
        new("standings", "standings/", "characters.read_standings"), new("fatigue", "fatigue/", "characters.read_fatigue"),
        new("industry_jobs", "industry/jobs/?include_completed=true", "industry.read_character_jobs"),
        new("mining", "mining/", "industry.read_character_mining"),
        new("wallet_journal", "wallet/journal/", "wallet.read_character_wallet"),
        new("wallet_transactions", "wallet/transactions/", "wallet.read_character_wallet"),
        new("orders", "orders/", "markets.read_character_orders"), new("orders_history", "orders/history/", "markets.read_character_orders"),
        new("asset_names", "assets/names/", "assets.read_assets"), new("asset_locations", "assets/locations/", "assets.read_assets")
    ];
    internal static string[] Scopes => Sections.Where(s => s.Scope != null).Select(s => "esi-" + s.Scope + ".v1").Distinct().ToArray();

    internal static async Task<bool> Write(HttpClient http, AuthorizedPilot pilot, string destination, Action<string> progress, CancellationToken token)
    {
        string temporary = destination + "." + Guid.NewGuid().ToString("N") + ".part";
        string dir = $"characters/{pilot.Id}_pilot";
        long[]? assets = null;
        var failures = new List<string>();
        int privateSections = 0;
        var granted = EveConsole.Auth.JwtHelper.GetScopes(pilot.AccessToken).ToHashSet(StringComparer.Ordinal);
        var started = DateTimeOffset.UtcNow;
        try {
            using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            using (var zip = new ZipArchive(file, ZipArchiveMode.Create)) {
                foreach (var section in Sections) {
                    token.ThrowIfCancellationRequested();
                    progress("Reading " + section.Name.Replace('_', ' ') + "...");
                    try {
                        if (section.Scope != null && !granted.Contains("esi-" + section.Scope + ".v1"))
                            throw new ExportError("Read permission was not granted.");
                        var url = $"https://esi.evetech.net/latest/characters/{pilot.Id}/{section.Route}";
                        JsonElement data;
                        if (section.Name is "asset_names" or "asset_locations") {
                            if (assets == null) throw new ExportError("Asset list is incomplete.");
                            var all = new List<JsonElement>();
                            foreach (var chunk in assets.Chunk(1000)) {
                                var page = await Request(http, pilot, url, chunk, token);
                                all.AddRange(page.Data.EnumerateArray());
                            }
                            data = JsonSerializer.SerializeToElement(all);
                        } else {
                            data = await ReadPages(http, pilot, url, section.Name, token);
                        }
                        if (section.Name == "assets") assets = data.EnumerateArray().Where(a => a.GetProperty("is_singleton").GetBoolean())
                            .Select(a => a.GetProperty("item_id").GetInt64()).Distinct().ToArray();
                        Add(zip, dir + "/" + section.Name + ".json", new { ok = true, statusCode = 200, data });
                        if (section.Scope != null) privateSections++;
                    }
                    catch (Exception ex) when (ex is HttpRequestException or JsonException or ExportError ||
                        ex is OperationCanceledException && !token.IsCancellationRequested) {
                        var error = ex is ExportError ? ex.Message : "ESI request failed or returned unreadable data.";
                        failures.Add(section.Name);
                        Add(zip, dir + "/" + section.Name + ".json", new { ok = false, error });
                    }
                }
                if (privateSections == 0) throw new ExportError("No private character data could be read from EVE. Retry the import.");
                var finished = DateTimeOffset.UtcNow;
                Add(zip, dir + "/_meta.json", new { characterID = pilot.Id, startedAt = started, finishedAt = finished, incompleteSections = failures });
                Add(zip, "account.json", new { dumpVersion = 1, username = "EVE Online · Tranquility", exportedAt = finished,
                    characters = new[] { new { characterID = pilot.Id, characterName = pilot.Name, dir } } });
            }
            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination);
            return failures.Count == 0;
        }
        finally { File.Delete(temporary); }
    }

    static void Add<T>(ZipArchive zip, string path, T data)
    {
        using var entry = zip.CreateEntry(path, CompressionLevel.Fastest).Open();
        JsonSerializer.Serialize(entry, data);
    }

    static async Task<JsonElement> ReadPages(HttpClient http, AuthorizedPilot pilot, string url, string name, CancellationToken ct)
    {
        var first = await Request(http, pilot, url, null, ct);
        if (first.Pages == 1 && (name != "wallet_transactions" || first.Data.GetArrayLength() < 2500)) return first.Data;
        var rows = first.Data.EnumerateArray().ToList();
        for (int page = 2; page <= first.Pages; page++) {
            var next = await Request(http, pilot, url + (url.Contains('?') ? "&" : "?") + "page=" + page, null, ct);
            if (next.Pages != first.Pages) throw new ExportError("ESI page count changed during export.");
            rows.AddRange(next.Data.EnumerateArray());
        }
        if (name == "wallet_transactions" && first.Pages == 1) {
            long cursor = rows.Min(t => t.GetProperty("transaction_id").GetInt64());
            while (true) {
                var next = await Request(http, pilot, url + "?from_id=" + cursor, null, ct);
                var batch = next.Data.EnumerateArray().Where(t => t.GetProperty("transaction_id").GetInt64() < cursor).ToList();
                rows.AddRange(batch);
                if (next.Data.GetArrayLength() < 2500) break;
                if (batch.Count == 0) throw new ExportError("Wallet cursor did not advance.");
                cursor = batch.Min(t => t.GetProperty("transaction_id").GetInt64());
            }
        }
        return JsonSerializer.SerializeToElement(rows);
    }

    static async Task<(JsonElement Data, int Pages)> Request(HttpClient http, AuthorizedPilot pilot, string url, long[]? ids, CancellationToken ct)
    {
        for (int attempt = 0; ; attempt++) {
            using var request = new HttpRequestMessage(ids == null ? HttpMethod.Get : HttpMethod.Post, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", pilot.AccessToken);
            request.Headers.Add("X-Compatibility-Date", "2025-05-13");
            if (ids != null) request.Content = JsonContent.Create(ids);
            using var response = await http.SendAsync(request, ct);
            int status = (int)response.StatusCode;
            if (attempt < 2 && (status is 420 or 429 || status >= 500)) {
                var retry = response.Headers.RetryAfter;
                var wait = retry?.Delta ?? (retry?.Date - DateTimeOffset.UtcNow) ?? TimeSpan.FromSeconds(1 << attempt);
                if (wait > TimeSpan.Zero) await Task.Delay(wait, ct);
                continue;
            }
            if (!response.IsSuccessStatusCode) throw new ExportError($"ESI returned HTTP {status}.");
            int pages = 1;
            if (response.Headers.TryGetValues("X-Pages", out var values) &&
                (!int.TryParse(values.SingleOrDefault(), out pages) || pages < 1 || pages > 10000))
                throw new ExportError("Invalid ESI page count.");
            return (await response.Content.ReadFromJsonAsync<JsonElement>(ct), pages);
        }
    }
}
