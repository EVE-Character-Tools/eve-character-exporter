// Modified 2026-12-08 for the EVE Console one-shot export build.
using System.Net.Sockets;
using EveConsole.Export;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace EveConsole.Auth;

/// <summary>
/// Handles the Eve ESI OAuth2 PKCE authentication flow.
/// Opens the system browser for login, catches the redirect via a local HTTP listener,
/// and exchanges the auth code for access/refresh tokens.
/// </summary>
public class EsiAuthService
{
    // -----------------------------------------------------------------------
    // Register your app at https://developers.eveonline.com
    // Set the callback URL to: http://localhost:5050/callback
    // -----------------------------------------------------------------------
    private const string ClientId      = "f56351b397494c5eb8de65f760e630bc";
    private const string CallbackUrl   = "http://localhost:5050/callback";
    private const string AuthEndpoint  = "https://login.eveonline.com/v2/oauth/authorize";
    private const string TokenEndpoint = "https://login.eveonline.com/v2/oauth/token";

    // Character-level scopes: no "corporation" in the scope name, not esi-corporations.* group.
    public static readonly string[] CharacterScopes =
    [
        "esi-access.read_lists.v1",
        "esi-activities.read_character.v1",
        "esi-alliances.read_contacts.v1",
        "esi-assets.read_assets.v1",
        "esi-calendar.read_calendar_events.v1",
        "esi-calendar.respond_calendar_events.v1",
        "esi-characters.read_agents_research.v1",
        "esi-characters.read_blueprints.v1",
        "esi-characters.read_chat_channels.v1",
        "esi-characters.read_contacts.v1",
        // Reads the character's OWN corp roles (/characters/{id}/roles/) — a character-token
        // scope, despite the "corporation" in the name. Must live here so character tokens
        // request it; the corp roles endpoint uses read_corporation_membership instead.
        "esi-characters.read_corporation_roles.v1",
        "esi-characters.read_fatigue.v1",
        "esi-characters.read_freelance_jobs.v1",
        "esi-characters.read_fw_stats.v1",
        "esi-characters.read_loyalty.v1",
        "esi-characters.read_medals.v1",
        "esi-characters.read_notifications.v1",
        "esi-characters.read_standings.v1",
        "esi-characters.read_titles.v1",
        "esi-characters.write_contacts.v1",
        "esi-clones.read_clones.v1",
        "esi-clones.read_implants.v1",
        "esi-contracts.read_character_contracts.v1",
        "esi-fittings.read_fittings.v1",
        "esi-fittings.write_fittings.v1",
        "esi-fleets.read_fleet.v1",
        "esi-fleets.write_fleet.v1",
        "esi-industry.read_character_jobs.v1",
        "esi-industry.read_character_mining.v1",
        "esi-killmails.read_killmails.v1",
        "esi-location.read_location.v1",
        "esi-location.read_online.v1",
        "esi-location.read_ship_type.v1",
        "esi-mail.organize_mail.v1",
        "esi-mail.read_mail.v1",
        "esi-mail.send_mail.v1",
        "esi-markets.read_character_orders.v1",
        "esi-markets.structure_markets.v1",
        "esi-planets.manage_planets.v1",
        "esi-planets.read_customs_offices.v1",
        "esi-search.search_structures.v1",
        "esi-skills.read_skills.v1",
        "esi-skills.read_skillqueue.v1",
        "esi-structures.read_character.v1",
        "esi-ui.open_window.v1",
        "esi-ui.write_waypoint.v1",
        "esi-universe.read_structures.v1",
        "esi-wallet.read_character_wallet.v1",
    ];

    // Corporation-level scopes: "corporation" in the scope name OR esi-corporations.* group.
    // ESI calls succeed only if the authenticated character holds the required in-game corp roles.
    public static readonly string[] CorporationScopes =
    [
        "esi-assets.read_corporation_assets.v1",
        "esi-contracts.read_corporation_contracts.v1",
        "esi-corporations.read_blueprints.v1",
        "esi-corporations.read_contacts.v1",
        "esi-corporations.read_container_logs.v1",
        "esi-corporations.read_corporation_membership.v1",
        "esi-corporations.read_divisions.v1",
        "esi-corporations.read_facilities.v1",
        "esi-corporations.read_freelance_jobs.v1",
        "esi-corporations.read_fw_stats.v1",
        "esi-corporations.read_medals.v1",
        "esi-corporations.read_projects.v1",
        "esi-corporations.read_standings.v1",
        "esi-corporations.read_starbases.v1",
        "esi-corporations.read_structures.v1",
        "esi-corporations.read_titles.v1",
        "esi-corporations.track_members.v1",
        "esi-industry.read_corporation_jobs.v1",
        "esi-industry.read_corporation_mining.v1",
        "esi-killmails.read_corporation_killmails.v1",
        "esi-markets.read_corporation_orders.v1",
        "esi-structures.read_corporation.v1",
        "esi-wallet.read_corporation_wallet.v1",
        "esi-wallet.read_corporation_wallets.v1",
    ];

    // Combined — used for display in the character details panel (all possible scopes).
    public static readonly string[] AllScopes = [.. CharacterScopes, .. CorporationScopes];

    // Alias kept so existing call sites compile without change.
    public static readonly string[] DefaultCharacterScopes = CharacterScopes;

    private readonly HttpClient _http;

    public EsiAuthService(HttpClient http)
    {
        _http = http;
    }

    // -----------------------------------------------------------------------
    // Public API
    // -----------------------------------------------------------------------

    /// <summary>
    /// Launches the full browser-based OAuth2 PKCE login and returns a token set.
    /// Pass custom scopes to request corporation-level access.
    /// </summary>
    public Task<TokenSet> LoginAsync(string[]? scopes = null, CancellationToken ct = default)
        => LoginAsync(scopes ?? DefaultCharacterScopes, uri => Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true }), ct);

    internal async Task<AuthorizedPilot> LoginForExport(Action<Uri> browser, CancellationToken ct)
    {
        var tokens = await LoginAsync(Snapshot.Scopes, browser, ct);
        return await SignIn.Validate(_http, tokens.AccessToken, ClientId, ct);
    }

    private async Task<TokenSet> LoginAsync(string[] scopes, Action<Uri> browser, CancellationToken ct)
    {
        var (verifier, challenge) = GeneratePkce();
        var state = GenerateState();
        var callback = new Uri(CallbackUrl);
        using var listener = new TcpListener(IPAddress.Loopback, callback.Port);
        listener.ExclusiveAddressUse = true;
        try { listener.Start(4); }
        catch (SocketException) { throw new ExportError("The EVE sign-in port is busy. Finish the other sign-in and retry."); }
        browser(new Uri(BuildAuthUrl(challenge, state, scopes)));
        var code = await SignIn.ReadCallback(listener, callback, state, ct);
        listener.Stop();
        return await ExchangeCodeAsync(code, verifier, ct);
    }

    /// <summary>
    /// Uses a saved refresh token to obtain a new access token without a browser prompt.
    /// </summary>
    public async Task<TokenSet> RefreshAsync(string refreshToken, CancellationToken ct = default)
    {
        using var body = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"]    = "refresh_token",
            ["refresh_token"] = refreshToken,
            ["client_id"]     = ClientId,
        });

        using var response = await _http.PostAsync(TokenEndpoint, body, ct);
        if (!response.IsSuccessStatusCode)
        {
            // Read the body before giving up on it: the status alone says "400" and nothing
            // else, and a 400 from the SSO is one of two very different things. invalid_grant
            // is the token itself being refused — dead for good, and the caller retires it.
            // Anything else (a 5xx, Cloudflare's 5xx page, a malformed reply) is the road, not
            // the token, and is reported as the transient failure it is, with the SSO's words.
            var text = await response.Content.ReadAsStringAsync(ct);
            if (response.StatusCode == HttpStatusCode.BadRequest && TryReadSsoError(text, out var err, out var desc)
                && err == "invalid_grant")
                throw new EsiTokenRevokedException(err, desc);

            var detail = text.Length > 200 ? text[..200] : text;
            throw new HttpRequestException(
                $"SSO token refresh failed: HTTP {(int)response.StatusCode} {response.ReasonPhrase}"
                + (detail.Length > 0 && !detail.TrimStart().StartsWith('<') ? $" — {detail}" : ""),
                null, response.StatusCode);
        }

        var json = await response.Content.ReadFromJsonAsync<TokenResponse>(ct);
        return TokenSet.FromResponse(json!);
    }

    /// <summary>The SSO's <c>{"error":"…","error_description":"…"}</c> body, if that is what came back.</summary>
    private static bool TryReadSsoError(string text, out string error, out string description)
    {
        error = ""; description = "";
        try
        {
            using var doc = JsonDocument.Parse(text);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            if (doc.RootElement.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String)
                error = e.GetString() ?? "";
            if (doc.RootElement.TryGetProperty("error_description", out var d) && d.ValueKind == JsonValueKind.String)
                description = d.GetString() ?? "";
            return error.Length > 0;
        }
        catch (JsonException) { return false; }
    }

    // -----------------------------------------------------------------------
    // Private helpers
    // -----------------------------------------------------------------------

    private static string BuildAuthUrl(string challenge, string state, string[] scopes)
    {
        var scope = Uri.EscapeDataString(string.Join(" ", scopes));
        return $"{AuthEndpoint}" +
               $"?response_type=code" +
               $"&client_id={ClientId}" +
               $"&redirect_uri={Uri.EscapeDataString(CallbackUrl)}" +
               $"&scope={scope}" +
               $"&state={state}" +
               $"&code_challenge={challenge}" +
               $"&code_challenge_method=S256";
    }

    private async Task<TokenSet> ExchangeCodeAsync(string code, string verifier, CancellationToken ct)
    {
        using var body = new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["grant_type"]    = "authorization_code",
            ["code"]          = code,
            ["client_id"]     = ClientId,
            ["redirect_uri"]  = CallbackUrl,
            ["code_verifier"] = verifier,
        });

        using var response = await _http.PostAsync(TokenEndpoint, body, ct);
        response.EnsureSuccessStatusCode();

        var json = await response.Content.ReadFromJsonAsync<TokenResponse>(ct);
        return TokenSet.FromResponse(json!);
    }

    // -----------------------------------------------------------------------
    // PKCE helpers
    // -----------------------------------------------------------------------

    private static (string verifier, string challenge) GeneratePkce()
    {
        var bytes     = RandomNumberGenerator.GetBytes(32);
        var verifier  = Base64UrlEncode(bytes);
        var hash      = SHA256.HashData(Encoding.ASCII.GetBytes(verifier));
        var challenge = Base64UrlEncode(hash);
        return (verifier, challenge);
    }

    private static string GenerateState()
        => Base64UrlEncode(RandomNumberGenerator.GetBytes(16));

    private static string Base64UrlEncode(byte[] bytes)
        => Convert.ToBase64String(bytes)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
}

// -----------------------------------------------------------------------
// Data transfer types
// -----------------------------------------------------------------------

public record TokenSet(
    string AccessToken,
    string RefreshToken,
    DateTimeOffset ExpiresAt)
{
    public bool IsExpired => DateTimeOffset.UtcNow >= ExpiresAt.AddSeconds(-30);

    public static TokenSet FromResponse(TokenResponse r) => new(
        r.AccessToken,
        r.RefreshToken,
        DateTimeOffset.UtcNow.AddSeconds(r.ExpiresIn));
}

public class TokenResponse
{
    [JsonPropertyName("access_token")]  public string AccessToken  { get; init; } = "";
    [JsonPropertyName("refresh_token")] public string RefreshToken { get; init; } = "";
    [JsonPropertyName("expires_in")]    public int    ExpiresIn    { get; init; }
    [JsonPropertyName("token_type")]    public string TokenType    { get; init; } = "";
}
