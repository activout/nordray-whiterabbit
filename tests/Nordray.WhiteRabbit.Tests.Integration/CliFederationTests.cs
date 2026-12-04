using System.Data.Common;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.Tokens;
using Nordray.WhiteRabbit.Core.Models;
using Nordray.WhiteRabbit.Core.Federation;
using Nordray.WhiteRabbit.Infrastructure.Database;
using RichardSzalay.MockHttp;

namespace Nordray.WhiteRabbit.Tests.Integration;

/// <summary>
/// The rabbit CLI flows end to end: exchange for humans (/cli/login codes) and CI workloads (GitHub, Forgejo), virtual
/// credentials, the Bunny proxy with a fake upstream, binding administration and the audit trail.
/// </summary>
public abstract class CliFederationTests : IAsyncLifetime
{
    protected const string Email = WhiteRabbitFactory.AllowedEmail;
    protected const string RealBunnyKey = "real-bunny-account-key-0123456789";

    protected TestDatabase _db = null!;
    protected WhiteRabbitFactory _factory = null!;
    protected HttpClient _client = null!;
    protected readonly List<HttpRequestMessage> _upstreamRequests = [];
    protected readonly List<string> _upstreamBodies = [];

    /// <summary>What the fake api.bunny.net answers; tests replace it.</summary>
    protected Func<HttpRequestMessage, HttpResponseMessage> _upstream =
        _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"ok":true}""") };

    public async ValueTask InitializeAsync()
    {
        _db = await TestDatabase.CreateAsync(migrate: false);
        _factory = new WhiteRabbitFactory(_db.ConnectionString, KeyRingEncryptionTests.NewKey());
        _factory.Upstream.When("https://api.bunny.net/*").Respond(request =>
        {
            var body = request.Content?.ReadAsStringAsync().GetAwaiter().GetResult() ?? "";
            lock (_upstreamRequests)
            {
                _upstreamRequests.Add(request);
                _upstreamBodies.Add(body);
            }
            return _upstream(request);
        });
        _client = _factory.CreateHttpsClient();
        await _client.GetAsync("/health"); // starts the app and applies migrations
    }

    public async ValueTask DisposeAsync()
    {
        await _factory.DisposeAsync();
        await _db.DisposeAsync();
    }

    // ================================================================ helpers

    protected sealed record BindingBody(
        string Issuer, string Repository, string? RepositoryId, string Ref, string WorkflowRef,
        string? Environment = null, string[]? Events = null, string[]? Capabilities = null,
        string[]? Sites = null, string? SitePrefix = null, string[]? Apps = null, string? AppPrefix = null,
        string? RefPrefix = null);

    protected static BindingBody GitHubBinding(string? environment = null) => new(
        "github", "activout/rabbit-ci-test", "123456", "refs/heads/main",
        "activout/rabbit-ci-test/.github/workflows/rabbit.yml@refs/heads/main",
        environment, Capabilities: ["statistics.read"]);

    protected static BindingBody ForgejoBinding() => new(
        "codebahn", "activout/rabbit-ci-test", null, "refs/heads/main",
        "activout/rabbit-ci-test/.forgejo/workflows/rabbit.yml@refs/heads/main",
        Capabilities: ["statistics.read"]);

    protected static string GitHubToken(Dictionary<string, object>? claims = null) =>
        IdentityTokens.Create(WhiteRabbitFactory.GitHubIssuer, WhiteRabbitFactory.FederationAudience, claims ?? IdentityTokens.GitHubClaims());

    protected static string ForgejoToken(Dictionary<string, object>? claims = null) =>
        IdentityTokens.Create(WhiteRabbitFactory.ForgejoIssuer, WhiteRabbitFactory.FederationAudience, claims ?? IdentityTokens.ForgejoClaims());

    /// <summary>A PKCE verifier as the rabbit CLI makes one: base64url of 32 random bytes.</summary>
    protected const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

    /// <summary>A code as /cli/login stores and hands to the CLI's loopback listener, bound to the verifier's S256 challenge.</summary>
    protected async Task<string> LoginCodeAsync(string email, string verifier = Verifier, TimeSpan? lifetime = null)
    {
        await CreateUserAsync(email);
        await using var scope = _factory.Services.CreateAsyncScope();
        var user = (await scope.ServiceProvider.GetRequiredService<IUserRepository>().FindByEmailAsync(email))!;
        var code = OpaqueToken.Generate(OpaqueToken.LoginCodePrefix);
        var now = DateTime.UtcNow;
        await scope.ServiceProvider.GetRequiredService<ICliLoginCodeDao>().InsertAsync(new CliLoginCode
        {
            CodeHash = OpaqueToken.Hash(code),
            CodeChallenge = Base64UrlEncoder.Encode(SHA256.HashData(System.Text.Encoding.ASCII.GetBytes(verifier))),
            UserId = user.Id,
            CreatedUtc = now,
            ExpiresUtc = now + (lifetime ?? TimeSpan.FromMinutes(2)),
        });
        return code;
    }

    protected async Task<(HttpStatusCode Status, JsonElement Body)> ExchangeCodeAsync(string code, string? verifier = Verifier)
    {
        var response = await _client.PostAsJsonAsync("/api/cli/exchange", new { code, code_verifier = verifier });
        return (response.StatusCode, await response.Content.ReadFromJsonAsync<JsonElement>());
    }

    /// <summary>A signed-in human with a stored Bunny key and a session for the rabbit CLI.</summary>
    protected async Task<string> HumanSessionAsync(string email = Email)
    {
        var (status, body) = await ExchangeCodeAsync(await LoginCodeAsync(email));
        Assert.Equal(HttpStatusCode.OK, status);
        return body.GetProperty("access_token").GetString()!;
    }

    protected async Task CreateUserAsync(string email)
    {
        await using var scope = _factory.Services.CreateAsyncScope();
        var users = scope.ServiceProvider.GetRequiredService<IUserRepository>();
        if (await users.FindByEmailAsync(email) is not null) return;
        await users.InsertAsync(new User { Subject = "subject-" + email, Email = email, CreatedUtc = DateTime.UtcNow, LastLoginUtc = DateTime.UtcNow });
        var user = (await users.FindByEmailAsync(email))!;
        var protector = scope.ServiceProvider.GetRequiredService<IDataProtectionProvider>().CreateProtector("BunnyApiKey.v1");
        await users.UpdateBunnyApiKeyAsync(user.Id, protector.Protect(RealBunnyKey));
    }

    protected async Task<(HttpStatusCode Status, JsonElement Body)> ExchangeAsync(string token)
    {
        var response = await _client.PostAsJsonAsync("/api/cli/exchange", new { subject_token = token });
        return (response.StatusCode, await response.Content.ReadFromJsonAsync<JsonElement>());
    }

    protected async Task AssertExchangeDenied(string token, string reason)
    {
        var (status, body) = await ExchangeAsync(token);
        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Equal(reason, body.GetProperty("reason").GetString());
        var events = await SecurityEventsAsync();
        Assert.Contains(events, e => (string?)e["EventType"] == "cli.exchange" && (string?)e["Outcome"] == "denied" && (string?)e["Reason"] == reason);
        Assert.Empty(_upstreamRequests);
    }

    protected async Task<(HttpStatusCode Status, JsonElement Body)> CreateBindingAsync(string session, BindingBody body)
    {
        var response = await SendAsync(HttpMethod.Post, "/api/admin/bindings", session, new
        {
            issuer = body.Issuer,
            repository = body.Repository,
            repository_id = body.RepositoryId,
            @ref = body.Ref,
            ref_prefix = body.RefPrefix,
            workflow_ref = body.WorkflowRef,
            environment = body.Environment,
            events = body.Events,
            capabilities = body.Capabilities,
            sites = body.Sites,
            site_prefix = body.SitePrefix,
            apps = body.Apps,
            app_prefix = body.AppPrefix,
        });
        var text = await response.Content.ReadAsStringAsync();
        return (response.StatusCode, text.Length == 0 ? default : JsonDocument.Parse(text).RootElement.Clone());
    }

    protected async Task<string> CredentialAsync(string session, params string[] capabilities)
    {
        var response = await SendAsync(HttpMethod.Post, "/api/cli/credentials", session, capabilities.Length > 0 ? new { capabilities } : null);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<JsonElement>()).GetProperty("access_key").GetString()!;
    }

    protected async Task<JsonElement> GetJsonAsync(string path, string session)
    {
        var response = await SendAsync(HttpMethod.Get, path, session);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadFromJsonAsync<JsonElement>();
    }

    protected Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, string session, object? body = null)
    {
        var request = new HttpRequestMessage(method, path);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", session);
        if (body is not null) request.Content = JsonContent.Create(body);
        return _client.SendAsync(request);
    }

    protected Task<HttpResponseMessage> ProxyAsync(
        string accessKey, string path, string? correlationId = null, Dictionary<string, string>? headers = null)
    {
        var request = new HttpRequestMessage(HttpMethod.Get, path);
        request.Headers.Add("AccessKey", accessKey);
        foreach (var (name, value) in headers ?? [])
            request.Headers.TryAddWithoutValidation(name, value);
        if (correlationId is not null) request.Headers.Add("X-Correlation-ID", correlationId);
        return _client.SendAsync(request);
    }

    protected async Task<List<Dictionary<string, object?>>> SecurityEventsAsync()
    {
        await using var connection = _db.Factory.Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT * FROM SecurityEvents ORDER BY Id";
        await using var reader = await command.ExecuteReaderAsync();
        var rows = new List<Dictionary<string, object?>>();
        while (await reader.ReadAsync())
            rows.Add(Enumerable.Range(0, reader.FieldCount).ToDictionary(reader.GetName, i => reader.IsDBNull(i) ? null : reader.GetValue(i)));
        return rows;
    }

    protected async Task AssertNoSecretsInAuditAsync(params string[] secrets)
    {
        foreach (var row in await SecurityEventsAsync())
            foreach (var value in row.Values.OfType<string>())
                foreach (var secret in secrets)
                    Assert.DoesNotContain(secret, value);

        // Nor anywhere else in the database: sessions and keys are stored as hashes only.
        await using var connection = _db.Factory.Create();
        await connection.OpenAsync();
        foreach (var table in new[] { "CliLoginCodes", "CliSessions", "VirtualCredentials", "SecurityEvents", "WorkloadBindings" })
        {
            await using var command = connection.CreateCommand();
            command.CommandText = $"SELECT * FROM {table}";
            await using var reader = await command.ExecuteReaderAsync();
            while (await reader.ReadAsync())
                for (var i = 0; i < reader.FieldCount; i++)
                    if (!reader.IsDBNull(i) && reader.GetValue(i) is string value)
                        foreach (var secret in secrets.Where(s => !s.StartsWith("real-", StringComparison.Ordinal)))
                            Assert.DoesNotContain(secret, value);
        }
    }

    protected async Task ExecuteAsync(string sql)
    {
        await using var connection = _db.Factory.Create();
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = sql;
        await command.ExecuteNonQueryAsync();
    }
}

public class CliFederationDiscoveryTests : CliFederationTests
{

    [Fact]
    public async Task Config_TellsTheCliItsAudienceAndCapabilities()
    {
        var config = await _client.GetFromJsonAsync<JsonElement>("/api/cli/config", TestContext.Current.CancellationToken);
        Assert.False(config.TryGetProperty("dex_client_id", out _));
        Assert.Equal(WhiteRabbitFactory.FederationAudience, config.GetProperty("federation_audience").GetString());
        Assert.Contains(config.GetProperty("capabilities").EnumerateArray(), c => c.GetProperty("name").GetString() == "statistics.read");
    }

    [Fact]
    public async Task Config_DescribesEachCapabilityAsAWhole()
    {
        var config = await _client.GetFromJsonAsync<JsonElement>("/api/cli/config", TestContext.Current.CancellationToken);
        var mcRead = config.GetProperty("capabilities").EnumerateArray().Single(c => c.GetProperty("name").GetString() == "mc.read");
        var description = mcRead.GetProperty("description").GetString()!;
        Assert.Contains("registries", description);
        Assert.Contains("redacted", description);
    }

}

public class CliFederationHumanExchangeTests : CliFederationTests
{

    [Fact]
    public async Task Human_LoginCode_GetsSessionWithEveryCapability()
    {
        var (status, body) = await ExchangeCodeAsync(await LoginCodeAsync(Email));

        Assert.Equal(HttpStatusCode.OK, status);
        var token = body.GetProperty("access_token").GetString()!;
        Assert.StartsWith("wrs_", token);
        Assert.Equal("human", body.GetProperty("principal").GetProperty("type").GetString());

        var whoami = await GetJsonAsync("/api/cli/whoami", token);
        Assert.Equal(Email, whoami.GetProperty("email").GetString());
        Assert.True(whoami.GetProperty("has_bunny_key").GetBoolean());
        var capabilities = whoami.GetProperty("capabilities").EnumerateArray().Select(e => e.GetString()).ToList();
        Assert.Contains("statistics.read", capabilities);
        Assert.Contains("mc.manage", capabilities);
    }

    [Fact]
    public async Task Human_LoginCode_CanBeUsedOnlyOnce()
    {
        var code = await LoginCodeAsync(Email);
        Assert.Equal(HttpStatusCode.OK, (await ExchangeCodeAsync(code)).Status);
        await AssertCodeDenied(code, Verifier, "invalid_login_code");
    }

    [Fact]
    public async Task Human_WrongVerifier_IsDeniedAndBurnsTheCode()
    {
        var code = await LoginCodeAsync(Email);
        await AssertCodeDenied(code, "wrongwrongwrongwrongwrongwrongwrongwrongwro", "code_verifier_mismatch");
        await AssertCodeDenied(code, Verifier, "invalid_login_code");
    }

    [Fact]
    public async Task Human_MissingVerifier_IsDenied() =>
        await AssertCodeDenied(await LoginCodeAsync(Email), null, "code_verifier_mismatch");

    [Fact]
    public async Task Human_ExpiredCode_IsDenied() =>
        await AssertCodeDenied(await LoginCodeAsync(Email, lifetime: TimeSpan.FromSeconds(-1)), Verifier, "invalid_login_code");

    [Fact]
    public async Task Human_UnknownOrMalformedCode_IsDenied()
    {
        await AssertCodeDenied(OpaqueToken.Generate(OpaqueToken.LoginCodePrefix), Verifier, "invalid_login_code");
        await AssertCodeDenied("not-a-code", Verifier, "invalid_login_code");
    }

    [Fact]
    public async Task Human_NotOnAllowList_IsDenied()
    {
        var code = await LoginCodeAsync("stranger@example.org");
        await AssertCodeDenied(code, Verifier, "user_not_allowed");
    }

    [Fact]
    public async Task Exchange_CodeAndSubjectTokenTogether_IsRejected()
    {
        var response = await _client.PostAsJsonAsync("/api/cli/exchange", new { code = await LoginCodeAsync(Email), code_verifier = Verifier, subject_token = GitHubToken() }, TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    private async Task AssertCodeDenied(string code, string? verifier, string reason)
    {
        var (status, body) = await ExchangeCodeAsync(code, verifier);
        Assert.Equal(HttpStatusCode.Unauthorized, status);
        Assert.Equal(reason, body.GetProperty("reason").GetString());
        Assert.Contains(await SecurityEventsAsync(), e => (string?)e["EventType"] == "cli.exchange" && (string?)e["Reason"] == reason);
        await AssertNoSecretsInAuditAsync(code, Verifier);
    }

}

public class CliFederationGitHubWorkloadTests : CliFederationTests
{

    [Fact]
    public async Task GitHub_MatchingBinding_EndToEnd_InjectsOwnerKeyAndAuditsWithoutSecrets()
    {
        var human = await HumanSessionAsync();
        var binding = await CreateBindingAsync(human, GitHubBinding());
        Assert.Equal(HttpStatusCode.Created, binding.Status);

        var (status, body) = await ExchangeAsync(GitHubToken());
        Assert.Equal(HttpStatusCode.OK, status);
        var session = body.GetProperty("access_token").GetString()!;
        var principal = body.GetProperty("principal");
        Assert.Equal("github_workload", principal.GetProperty("type").GetString());
        Assert.Equal("123456", principal.GetProperty("repository_id").GetString());
        Assert.Equal(Email, principal.GetProperty("owner").GetString());

        var key = await CredentialAsync(session);
        Assert.StartsWith("wrk_", key);

        var response = await ProxyAsync(key, "/proxy/api.bunny.net/statistics", correlationId: "corr-123", headers: new()
        {
            ["Cookie"] = "WhiteRabbit.Session=secret",
            ["Proxy-Authorization"] = "Basic c2VjcmV0",
            ["X-Remote-User"] = "victim@example.com",
        });
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("corr-123", response.Headers.GetValues("X-Correlation-ID").Single());

        // Upstream got the owner's real key, and none of the caller's credentials.
        var upstream = Assert.Single(_upstreamRequests);
        Assert.Equal("https://api.bunny.net/statistics", upstream.RequestUri!.ToString());
        Assert.Equal(RealBunnyKey, upstream.Headers.GetValues("AccessKey").Single());
        foreach (var header in new[] { "Authorization", "Cookie", "Proxy-Authorization", "X-Remote-User" })
            Assert.False(upstream.Headers.Contains(header), header);

        // Every step is audited, attributed to the workload, and no secret appears anywhere in the trail.
        var events = await SecurityEventsAsync();
        var proxy = events.Single(e => (string?)e["EventType"] == "proxy.request");
        Assert.Equal("allowed", proxy["Outcome"]);
        Assert.Equal("github_workload", proxy["PrincipalType"]);
        Assert.Equal("123456", proxy["RepositoryId"]);
        Assert.Equal("4242", proxy["RunId"]);
        Assert.Equal("core.statistics.get", proxy["OperationId"]);
        Assert.Equal(200L, proxy["UpstreamStatus"]);
        Assert.Equal("corr-123", proxy["CorrelationId"]);
        Assert.NotNull(proxy["CredentialId"]);
        Assert.Contains(events, e => (string?)e["EventType"] == "cli.exchange" && (string?)e["Outcome"] == "allowed" && (string?)e["PrincipalType"] == "github_workload");
        Assert.Contains(events, e => (string?)e["EventType"] == "cli.credential");
        Assert.Contains(events, e => (string?)e["EventType"] == "admin.binding.create");
        await AssertNoSecretsInAuditAsync(human, session, key, RealBunnyKey);
    }

    public static TheoryData<string, string> GitHubNegativeCases() => new()
    {
        { "repository_id", "no_matching_binding" },
        { "repository_name", "no_matching_binding" },
        { "ref", "no_matching_binding" },
        { "workflow_ref", "no_matching_binding" },
        { "workflow_ref_other_ref", "workflow_ref_mismatch" },
        { "pull_request", "event_not_allowed" },
        { "pull_request_target", "event_not_allowed" },
        { "event_not_listed", "no_matching_binding" },
        { "pr_ref", "ref_not_allowed" },
        { "environment", "no_matching_binding" },
        { "audience_prod", "wrong_audience" },
        { "audience_cli_client", "wrong_audience" },
        { "unknown_issuer", "untrusted_issuer" },
        { "wrong_key", "invalid_signature" },
        { "expired", "token_expired" },
        { "not_yet_valid", "token_not_yet_valid" },
        { "too_long_lived", "token_lifetime_too_long" },
        // An HMAC token signed with a guessed secret (the classic RSA/HMAC confusion attack).
        { "hs256", "algorithm_not_allowed" },
        // The issuer's real key, but an algorithm outside the RS256-only allow-list.
        { "rs384", "algorithm_not_allowed" },
        { "missing_repository_id", "missing_claims" },
    };

    [Theory]
    [MemberData(nameof(GitHubNegativeCases))]
    public async Task GitHub_ForgedOrOverbroadClaims_AreDeniedAndAudited(string variant, string reason)
    {
        var human = await HumanSessionAsync();
        Assert.Equal(HttpStatusCode.Created, (await CreateBindingAsync(human, GitHubBinding(environment: "production"))).Status);

        var claims = IdentityTokens.GitHubClaims(environment: "production");
        string audience = WhiteRabbitFactory.FederationAudience, issuer = WhiteRabbitFactory.GitHubIssuer;
        DateTime? issuedAt = null;
        TimeSpan? lifetime = null;
        SigningCredentials? credentials = null;
        switch (variant)
        {
            case "repository_id": claims["repository_id"] = "654321"; break;
            case "repository_name": claims = IdentityTokens.GitHubClaims(repository: "activout/other", environment: "production"); claims["repository_id"] = "123456"; break;
            case "ref": claims = IdentityTokens.GitHubClaims(@ref: "refs/heads/feature", environment: "production"); break;
            case "workflow_ref": claims["workflow_ref"] = "activout/rabbit-ci-test/.github/workflows/other.yml@refs/heads/main"; break;
            case "workflow_ref_other_ref": claims["workflow_ref"] = "activout/rabbit-ci-test/.github/workflows/rabbit.yml@refs/heads/feature"; break;
            case "pull_request": claims["event_name"] = "pull_request"; break;
            case "pull_request_target": claims["event_name"] = "pull_request_target"; break;
            case "event_not_listed": claims["event_name"] = "schedule"; break;
            case "pr_ref":
                claims["ref"] = "refs/pull/1/merge";
                claims["workflow_ref"] = "activout/rabbit-ci-test/.github/workflows/rabbit.yml@refs/pull/1/merge";
                break;
            case "environment": claims["environment"] = "staging"; break;
            case "audience_prod": audience = "whiterabbit:prod"; break;
            case "audience_cli_client": audience = "rabbit-cli"; break;
            case "unknown_issuer": issuer = "https://evil.example"; credentials = new SigningCredentials(WhiteRabbitFactory.IssuerKeys[WhiteRabbitFactory.GitHubIssuer], SecurityAlgorithms.RsaSha256); break;
            case "wrong_key": credentials = new SigningCredentials(new RsaSecurityKey(RSA.Create(2048)) { KeyId = "github-key" }, SecurityAlgorithms.RsaSha256); break;
            case "expired": issuedAt = DateTime.UtcNow.AddMinutes(-30); break;
            case "not_yet_valid": issuedAt = DateTime.UtcNow.AddMinutes(10); break;
            case "too_long_lived": lifetime = TimeSpan.FromHours(12); break;
            case "hs256": credentials = new SigningCredentials(new SymmetricSecurityKey(RandomNumberGenerator.GetBytes(32)) { KeyId = "github-key" }, SecurityAlgorithms.HmacSha256); break;
            case "rs384": credentials = new SigningCredentials(WhiteRabbitFactory.IssuerKeys[WhiteRabbitFactory.GitHubIssuer], SecurityAlgorithms.RsaSha384); break;
            case "missing_repository_id": claims.Remove("repository_id"); break;
            default: throw new ArgumentException(variant);
        }

        await AssertExchangeDenied(IdentityTokens.Create(issuer, audience, claims, issuedAt, lifetime, credentials), reason);
    }

    [Fact]
    public async Task GitHub_EnvironmentBinding_RequiresThatEnvironment()
    {
        var human = await HumanSessionAsync();
        await CreateBindingAsync(human, GitHubBinding(environment: "production"));

        Assert.Equal(HttpStatusCode.OK, (await ExchangeAsync(GitHubToken(IdentityTokens.GitHubClaims(environment: "production")))).Status);
        await AssertExchangeDenied(GitHubToken(IdentityTokens.GitHubClaims()), "no_matching_binding");
    }

    [Fact]
    public async Task GitHub_TwoMatchingBindings_AreAmbiguousAndDenied()
    {
        var human = await HumanSessionAsync();
        await CreateBindingAsync(human, GitHubBinding());
        await CreateBindingAsync(human, GitHubBinding());
        await AssertExchangeDenied(GitHubToken(), "ambiguous_binding");
    }

}

public class CliFederationForgejoWorkloadTests : CliFederationTests
{

    [Fact]
    public async Task Forgejo_MatchingBinding_GetsWorkloadSession()
    {
        var human = await HumanSessionAsync();
        Assert.Equal(HttpStatusCode.Created, (await CreateBindingAsync(human, ForgejoBinding())).Status);

        var (status, body) = await ExchangeAsync(ForgejoToken());
        Assert.Equal(HttpStatusCode.OK, status);
        var session = body.GetProperty("access_token").GetString()!;
        Assert.Equal("forgejo_workload", body.GetProperty("principal").GetProperty("type").GetString());

        var response = await ProxyAsync(await CredentialAsync(session), "/proxy/api.bunny.net/statistics");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Forgejo_RefPrefixBinding_AcceptsOnlyMatchingTags()
    {
        var human = await HumanSessionAsync();
        var (status, created) = await CreateBindingAsync(human, ForgejoBinding() with
        {
            Ref = "", RefPrefix = "refs/tags/v", WorkflowRef = "activout/rabbit-ci-test/.forgejo/workflows/rabbit.yml",
        });
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.Equal("refs/tags/v", created.GetProperty("ref_prefix").GetString());

        Assert.Equal(HttpStatusCode.OK, (await ExchangeAsync(ForgejoToken(IdentityTokens.ForgejoClaims(@ref: "refs/tags/v1.2.3")))).Status);
        await AssertExchangeDenied(ForgejoToken(IdentityTokens.ForgejoClaims(@ref: "refs/heads/main")), "no_matching_binding");
    }

    [Theory]
    [InlineData("pull_request", "event_not_allowed")]
    [InlineData("other_repository", "no_matching_binding")]
    [InlineData("github_issuer_for_forgejo_binding", "no_matching_binding")]
    public async Task Forgejo_Negative(string variant, string reason)
    {
        var human = await HumanSessionAsync();
        await CreateBindingAsync(human, ForgejoBinding());
        var token = variant switch
        {
            "pull_request" => ForgejoToken(IdentityTokens.ForgejoClaims(eventName: "pull_request")),
            "other_repository" => ForgejoToken(IdentityTokens.ForgejoClaims(repository: "activout/other")),
            // Same repository and refs, but signed by GitHub: a binding is for one issuer only.
            "github_issuer_for_forgejo_binding" => IdentityTokens.Create(WhiteRabbitFactory.GitHubIssuer, WhiteRabbitFactory.FederationAudience,
                IdentityTokens.ForgejoClaims().Append(new KeyValuePair<string, object>("repository_id", "1")).ToDictionary()),
            _ => throw new ArgumentException(variant),
        };
        await AssertExchangeDenied(token, reason);
    }

    [Fact]
    public async Task Forgejo_BindingCannotRequireGitHubOnlyClaims()
    {
        var human = await HumanSessionAsync();
        var (status, body) = await CreateBindingAsync(human, ForgejoBinding() with { RepositoryId = "42" });
        Assert.Equal(HttpStatusCode.BadRequest, status);
        Assert.Equal("invalid_binding", body.GetProperty("error").GetString());
    }

}

public class CliFederationBindingAdministrationTests : CliFederationTests
{

    [Theory]
    [InlineData("pull_request")]
    [InlineData("pull_request_target")]
    public async Task Admin_BindingAllowingPullRequests_IsRejected(string eventName)
    {
        var human = await HumanSessionAsync();
        var (status, _) = await CreateBindingAsync(human, GitHubBinding() with { Events = ["push", eventName] });
        Assert.Equal(HttpStatusCode.BadRequest, status);
    }

    [Fact]
    public async Task Admin_UnknownCapabilityOrIssuer_IsRejected()
    {
        var human = await HumanSessionAsync();
        Assert.Equal(HttpStatusCode.BadRequest, (await CreateBindingAsync(human, GitHubBinding() with { Capabilities = ["account.delete"] })).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await CreateBindingAsync(human, GitHubBinding() with { Issuer = "gitlab" })).Status);
    }

    [Fact]
    public async Task Admin_WorkloadSessionCannotManageBindings()
    {
        var human = await HumanSessionAsync();
        await CreateBindingAsync(human, GitHubBinding());
        var workload = (await ExchangeAsync(GitHubToken())).Body.GetProperty("access_token").GetString()!;

        Assert.Equal(HttpStatusCode.Forbidden, (await CreateBindingAsync(workload, GitHubBinding())).Status);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/api/admin/bindings", workload)).StatusCode);
    }

    [Fact]
    public async Task Admin_VirtualKeyOrIdentityTokenOrCookieless_CannotUseCliOrAdminApi()
    {
        var human = await HumanSessionAsync();
        var key = await CredentialAsync(human);

        var withKey = new HttpRequestMessage(HttpMethod.Get, "/api/admin/bindings");
        withKey.Headers.Add("AccessKey", key);
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(withKey, TestContext.Current.CancellationToken)).StatusCode);

        var withIdToken = new HttpRequestMessage(HttpMethod.Get, "/api/cli/whoami");
        withIdToken.Headers.Authorization = new AuthenticationHeaderValue("Bearer", GitHubToken());
        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.SendAsync(withIdToken, TestContext.Current.CancellationToken)).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await _client.GetAsync("/api/cli/whoami", TestContext.Current.CancellationToken)).StatusCode);
    }

    [Fact]
    public async Task Admin_RevokedBinding_StopsNewSessionsAndExistingKeys()
    {
        var human = await HumanSessionAsync();
        var (_, created) = await CreateBindingAsync(human, GitHubBinding());
        var bindingId = created.GetProperty("id").GetInt64();
        var workload = (await ExchangeAsync(GitHubToken())).Body.GetProperty("access_token").GetString()!;
        var key = await CredentialAsync(workload);

        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Delete, $"/api/admin/bindings/{bindingId}", human)).StatusCode);

        Assert.Equal(HttpStatusCode.Forbidden, (await ProxyAsync(key, "/proxy/api.bunny.net/statistics")).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Post, "/api/cli/credentials", workload)).StatusCode);
        await AssertExchangeDenied(GitHubToken(), "no_matching_binding");
        Assert.Empty(_upstreamRequests);
    }

    [Fact]
    public async Task Admin_CannotRevokeAnotherTenantsBinding()
    {
        var human = await HumanSessionAsync();
        var (_, created) = await CreateBindingAsync(human, GitHubBinding());
        var other = await HumanSessionAsync("other@" + WhiteRabbitFactory.AllowedDomain);

        var response = await SendAsync(HttpMethod.Delete, $"/api/admin/bindings/{created.GetProperty("id").GetInt64()}", other);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await ExchangeAsync(GitHubToken())).Status);
    }

}

public class CliFederationCredentialsAndProxyTests : CliFederationTests
{

    [Fact]
    public async Task Credentials_CannotBeBroaderThanTheSession()
    {
        await CreateBindingAsync(await HumanSessionAsync(), GitHubBinding()); // statistics.read only
        var workload = (await ExchangeAsync(GitHubToken())).Body.GetProperty("access_token").GetString()!;
        var response = await SendAsync(HttpMethod.Post, "/api/cli/credentials", workload, new { capabilities = new[] { "statistics.read", "mc.read" } });
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("mc.read", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Credentials_NarrowedKey_CannotUseOtherCapabilities()
    {
        var human = await HumanSessionAsync();
        var key = await CredentialAsync(human, "mc.read");

        var response = await ProxyAsync(key, "/proxy/api.bunny.net/statistics");
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("capability_not_granted", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Empty(_upstreamRequests);
    }

    [Fact]
    public async Task Proxy_ExpiredVirtualKey_IsRejected()
    {
        var human = await HumanSessionAsync();
        var key = await CredentialAsync(human);
        await ExecuteAsync("UPDATE VirtualCredentials SET ExpiresUtc = '2000-01-01 00:00:00.000'");

        var response = await ProxyAsync(key, "/proxy/api.bunny.net/statistics");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("access_key_expired", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Proxy_RealBunnyKeyOrGarbage_IsRefusedAndNeverForwarded()
    {
        Assert.Equal(HttpStatusCode.Unauthorized, (await ProxyAsync(RealBunnyKey, "/proxy/api.bunny.net/statistics")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await ProxyAsync("wrk_" + new string('A', 43), "/proxy/api.bunny.net/statistics")).StatusCode);
        Assert.Empty(_upstreamRequests);
    }

    [Fact]
    public async Task Proxy_SessionTokenIsNotAProxyCredential()
    {
        var human = await HumanSessionAsync();
        var response = await SendAsync(HttpMethod.Get, "/proxy/api.bunny.net/statistics", human);
        // The proxy reads only AccessKey; a session token in Authorization is not a credential there.
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(_upstreamRequests);
    }

    [Fact]
    public async Task Proxy_UnsupportedOperation_IsNotFoundEvenWithAValidKey_AndAudited()
    {
        var human = await HumanSessionAsync();
        Assert.Equal(HttpStatusCode.NotFound, (await ProxyAsync(await CredentialAsync(human), "/proxy/api.bunny.net/apikey?secret=x")).StatusCode);

        var denied = (await SecurityEventsAsync()).Single(e => (string?)e["Reason"] == "unsupported_operation");
        Assert.Equal("proxy.request", denied["EventType"]);
        Assert.Equal("/proxy/api.bunny.net/apikey", denied["Path"]); // never the query string
        Assert.Equal(404L, denied["HttpStatus"]);
        Assert.Empty(_upstreamRequests);
    }

    [Theory]
    [InlineData("/api/cli/revoke", "{\"credential_id\":123}", "application/json", HttpStatusCode.BadRequest)]
    [InlineData("/api/cli/revoke", "{not json", "application/json", HttpStatusCode.BadRequest)]
    [InlineData("/api/cli/revoke", "credential_id=abc", "application/x-www-form-urlencoded", HttpStatusCode.UnsupportedMediaType)]
    [InlineData("/api/cli/credentials", "{\"capabilities\":\"statistics.read\"}", "application/json", HttpStatusCode.BadRequest)]
    [InlineData("/api/cli/credentials", "null", "application/json", HttpStatusCode.BadRequest)]
    public async Task MalformedBodies_AreRejectedNotTreatedAsEmpty(string path, string body, string contentType, HttpStatusCode expected)
    {
        var human = await HumanSessionAsync();
        var request = new HttpRequestMessage(HttpMethod.Post, path) { Content = new StringContent(body, System.Text.Encoding.UTF8, contentType) };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", human);

        Assert.Equal(expected, (await _client.SendAsync(request, TestContext.Current.CancellationToken)).StatusCode);

        // Nothing was revoked and no credential was issued.
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/api/cli/whoami", human)).StatusCode);
        Assert.DoesNotContain(await SecurityEventsAsync(), e => (string?)e["EventType"] is "cli.revoke" or "cli.credential");
    }

    [Fact]
    public async Task Admin_OwnerRemovedFromAllowList_CannotListBindings()
    {
        var human = await HumanSessionAsync();
        await CreateBindingAsync(human, GitHubBinding());
        await ExecuteAsync($"UPDATE Users SET Email = 'gone@example.org' WHERE Email = '{Email}'");

        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/api/admin/bindings", human)).StatusCode);
    }

    [Fact]
    public async Task Revoke_EndsSessionAndItsKeys()
    {
        var human = await HumanSessionAsync();
        var key = await CredentialAsync(human);

        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Post, "/api/cli/revoke", human)).StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await SendAsync(HttpMethod.Get, "/api/cli/whoami", human)).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await ProxyAsync(key, "/proxy/api.bunny.net/statistics")).StatusCode);
    }

    [Fact]
    public async Task Revoke_OneCredential_LeavesTheSession()
    {
        var human = await HumanSessionAsync();
        var credential = await (await SendAsync(HttpMethod.Post, "/api/cli/credentials", human)).Content.ReadFromJsonAsync<JsonElement>(TestContext.Current.CancellationToken);

        var response = await SendAsync(HttpMethod.Post, "/api/cli/revoke", human, new { credential_id = credential.GetProperty("credential_id").GetString() });
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);

        Assert.Equal(HttpStatusCode.Unauthorized, (await ProxyAsync(credential.GetProperty("access_key").GetString()!, "/proxy/api.bunny.net/statistics")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await SendAsync(HttpMethod.Get, "/api/cli/whoami", human)).StatusCode);
    }

    [Fact]
    public async Task OwnerRemovedFromAllowList_LosesWorkloadAccess()
    {
        var human = await HumanSessionAsync();
        await CreateBindingAsync(human, GitHubBinding());
        var key = await CredentialAsync((await ExchangeAsync(GitHubToken())).Body.GetProperty("access_token").GetString()!);

        // Rename the owner to an address outside the allow-list, as if the operator had removed them.
        await ExecuteAsync($"UPDATE Users SET Email = 'gone@example.org' WHERE Email = '{Email}'");

        var response = await ProxyAsync(key, "/proxy/api.bunny.net/statistics");
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("user_not_allowed", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

}

public class CliFederationMagicContainersAndDatabaseTests : CliFederationTests
{

    private const string AppWithSecrets = """
        {"id":"app-1","name":"nordray-access-test","containerTemplates":[
          {"id":"c-api","name":"api","image":"codebahn.net/activout/nordray-access:abc",
           "environmentVariables":[{"name":"NORDRAY_VAULT_STORAGE_PASSWORD","value":"vault-secret-1"},{"name":"MODE","value":"prod"}]},
          {"id":"c-dex","name":"dex","environmentVariables":[{"name":"DEX_CLIENT_SECRET","value":"dex-secret-2"}]}]}
        """;

    private static HttpResponseMessage Json(string body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(status) { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };

    [Fact]
    public async Task McAppGet_RedactsEnvironmentValuesButKeepsIds()
    {
        _upstream = _ => Json(AppWithSecrets);
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.read");

        var response = await ProxyAsync(key, "/proxy/api.bunny.net/mc/apps/app-1");
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("https://api.bunny.net/mc/apps/app-1", Assert.Single(_upstreamRequests).RequestUri!.ToString());
        Assert.False(_upstreamRequests[0].Headers.Contains("Accept-Encoding"), "redacted routes read the upstream body uncompressed");
        Assert.DoesNotContain("vault-secret-1", body);
        Assert.DoesNotContain("dex-secret-2", body);
        Assert.DoesNotContain("\"prod\"", body);
        var app = JsonDocument.Parse(body).RootElement;
        Assert.Equal("c-api", app.GetProperty("containerTemplates")[0].GetProperty("id").GetString());
        Assert.Equal("NORDRAY_VAULT_STORAGE_PASSWORD", app.GetProperty("containerTemplates")[0].GetProperty("environmentVariables")[0].GetProperty("name").GetString());
        Assert.Equal("[redacted by White Rabbit]", app.GetProperty("containerTemplates")[0].GetProperty("environmentVariables")[0].GetProperty("value").GetString());
    }

    [Fact]
    public async Task McRegistryList_RedactsPasswordFragments()
    {
        _upstream = _ => Json("""{"items":[{"id":7,"hostName":"codebahn.net","isPublic":false,"firstPasswordSymbols":"ab","lastPasswordSymbols":"yz"}]}""");
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.read");

        var body = await (await ProxyAsync(key, "/proxy/api.bunny.net/mc/registries")).Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        var item = JsonDocument.Parse(body).RootElement.GetProperty("items")[0];
        Assert.Equal(7, item.GetProperty("id").GetInt32());
        Assert.Equal("[redacted by White Rabbit]", item.GetProperty("firstPasswordSymbols").GetString());
        Assert.Equal("[redacted by White Rabbit]", item.GetProperty("lastPasswordSymbols").GetString());
    }

    [Fact]
    public async Task McDeploy_RequiresMcDeploy_ForwardsTheBody_AndRedactsTheAnswer()
    {
        _upstream = _ => Json("""{"id":"c-api","image":"new","environmentVariables":[{"name":"X","value":"secret-3"}]}""");
        var human = await HumanSessionAsync();
        var readOnly = await CredentialAsync(human, "mc.read");
        var patch = """{"image":"codebahn.net/activout/nordray-access:def"}""";

        Assert.Equal(HttpStatusCode.Forbidden, (await SendWithKeyAsync(HttpMethod.Patch, "/proxy/api.bunny.net/mc/apps/app-1/containers/c-api", readOnly, patch)).StatusCode);
        Assert.Empty(_upstreamRequests);

        var deployer = await CredentialAsync(human, "mc.read", "mc.deploy");
        var response = await SendWithKeyAsync(HttpMethod.Patch, "/proxy/api.bunny.net/mc/apps/app-1/containers/c-api", deployer, patch);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(patch, Assert.Single(_upstreamBodies));
        Assert.DoesNotContain("secret-3", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task McRedactedRoute_UnparsableSuccess_IsNotPassedThrough()
    {
        _upstream = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("NORDRAY_VAULT_STORAGE_PASSWORD=vault-secret-1") };
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.read");

        var response = await ProxyAsync(key, "/proxy/api.bunny.net/mc/apps/app-1");

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.DoesNotContain("vault-secret-1", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        // Bunny succeeded; the audit says so, and why White Rabbit refused the answer.
        var audit = (await SecurityEventsAsync()).Last(e => (string?)e["EventType"] == "proxy.request");
        Assert.Equal(502L, audit["HttpStatus"]);
        Assert.Equal(200L, audit["UpstreamStatus"]);
        Assert.Equal("response_not_redactable", (string?)audit["Reason"]);
    }

    [Theory]
    [InlineData("""{"imageTag":"def","environmentVariables":[{"name":"X","value":"y"}]}""", "environmentVariables")]
    [InlineData("""{"environmentVariables":[]}""", "environmentVariables")]
    [InlineData("""{"EnvironmentVariables":null}""", "EnvironmentVariables")]
    [InlineData("""{"imageTag":"def","endpoints":[]}""", "endpoints")]
    [InlineData("""{"volumeMounts":[{"name":"v","mountPath":"/"}]}""", "volumeMounts")]
    [InlineData("""{"entryPoint":{"command":"sh"}}""", "entryPoint")]
    public async Task McDeploy_CanChangeOnlyTheImage(string patch, string refusedField)
    {
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.deploy", "mc.env");

        var response = await SendWithKeyAsync(HttpMethod.Patch, "/proxy/api.bunny.net/mc/apps/app-1/containers/c-api", key, patch);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken)).RootElement;
        Assert.Equal("body_field_not_allowed", body.GetProperty("error").GetString());
        Assert.Contains(body.GetProperty("fields").EnumerateArray(), f => f.GetString() == refusedField);
        Assert.Empty(_upstreamRequests);
        var audit = (await SecurityEventsAsync()).Last(e => (string?)e["EventType"] == "proxy.request");
        Assert.Equal("body_field_not_allowed", (string?)audit["Reason"]);
        Assert.Null(audit["UpstreamStatus"]);
    }

    [Fact]
    public async Task McDeploy_ImageFieldsAreForwarded_InAnyCase()
    {
        _upstream = _ => Json("""{"id":"c-api"}""");
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.deploy");
        var patch = """{"ImageTag":"def","imageRegistryId":"reg-1","imageNamespace":"activout","imageName":"x","imagePullPolicy":"Always"}""";

        var response = await SendWithKeyAsync(HttpMethod.Patch, "/proxy/api.bunny.net/mc/apps/app-1/containers/c-api", key, patch);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(JsonNode.Parse(patch)!.ToJsonString(), JsonNode.Parse(Assert.Single(_upstreamBodies))!.ToJsonString());
    }

    private const string EnvPath = "/proxy/api.bunny.net/mc/apps/app-1/containers/c-api/env";

    /// <summary>Upstream with one container holding two secrets; PUT env echoes the stored variables back.</summary>
    private void ContainerWithSecretsUpstream() => _upstream = request =>
        request.Method == HttpMethod.Get
            ? Json("""{"id":"c-api","environmentVariables":[{"name":"DB_TOKEN","value":"db-secret-1"},{"name":"MODE","value":"test"}]}""")
            : Json("""{"id":"c-api","environmentVariables":[{"name":"DB_TOKEN","value":"db-secret-1"},{"name":"MODE","value":"prod"},{"name":"NEW","value":"new-secret-2"}]}""");

    [Fact]
    public async Task EnvSet_PlaceholdersKeepTheirCurrentValues_AndTheAnswerIsRedacted()
    {
        ContainerWithSecretsUpstream();
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.read", "mc.env");

        // What `bunny apps env set NEW …` sends after reading the (redacted) container through White Rabbit.
        var response = await SendWithKeyAsync(HttpMethod.Put, EnvPath, key,
            """{"DB_TOKEN":"[redacted by White Rabbit]","MODE":"prod","NEW":"new-secret-2"}""");
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(2, _upstreamRequests.Count);
        Assert.Equal(HttpMethod.Get, _upstreamRequests[0].Method);
        Assert.Equal("https://api.bunny.net/mc/apps/app-1/containers/c-api", _upstreamRequests[0].RequestUri!.ToString());
        Assert.Equal(HttpMethod.Put, _upstreamRequests[1].Method);
        Assert.Equal("https://api.bunny.net/mc/apps/app-1/containers/c-api/env", _upstreamRequests[1].RequestUri!.ToString());
        var sent = JsonDocument.Parse(_upstreamBodies[1]).RootElement;
        Assert.Equal("db-secret-1", sent.GetProperty("DB_TOKEN").GetString());
        Assert.Equal("prod", sent.GetProperty("MODE").GetString());
        Assert.Equal("new-secret-2", sent.GetProperty("NEW").GetString());
        Assert.DoesNotContain("db-secret-1", body);
        Assert.DoesNotContain("new-secret-2", body);
    }

    [Fact]
    public async Task EnvSet_WithoutPlaceholders_IsForwardedUnchanged_WithoutReadingFirst()
    {
        ContainerWithSecretsUpstream();
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.env");
        var env = """{"MODE":"prod"}""";

        Assert.Equal(HttpStatusCode.OK, (await SendWithKeyAsync(HttpMethod.Put, EnvPath, key, env)).StatusCode);

        Assert.Equal(HttpMethod.Put, Assert.Single(_upstreamRequests).Method);
        Assert.Equal(env, JsonNode.Parse(_upstreamBodies[0])!.ToJsonString());
    }

    [Fact]
    public async Task EnvSet_PlaceholderForAnUnknownVariable_IsRefused()
    {
        ContainerWithSecretsUpstream();
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.env");

        var response = await SendWithKeyAsync(HttpMethod.Put, EnvPath, key, """{"OTHER":"[redacted by White Rabbit]"}""");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("redacted_value_unknown", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(HttpMethod.Get, Assert.Single(_upstreamRequests).Method);
        var audit = (await SecurityEventsAsync()).Last(e => (string?)e["EventType"] == "proxy.request");
        Assert.Equal("redacted_value_unknown", (string?)audit["Reason"]);
        Assert.Null(audit["UpstreamStatus"]);
    }

    [Fact]
    public async Task EnvSet_WhenTheCurrentValuesCannotBeRead_NothingIsWritten()
    {
        _upstream = _ => Json("""{"error":"nope"}""", HttpStatusCode.NotFound);
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.env");

        var response = await SendWithKeyAsync(HttpMethod.Put, EnvPath, key, """{"DB_TOKEN":"[redacted by White Rabbit]"}""");

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.DoesNotContain(_upstreamRequests, r => r.Method == HttpMethod.Put);
    }

    [Theory]
    [InlineData("""["A","B"]""")]
    [InlineData("""{"A":1}""")]
    [InlineData("""{"A":{"value":"x"}}""")]
    [InlineData("not json")]
    public async Task EnvSet_BodyMustBeAnObjectOfStrings(string body)
    {
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.env");

        var response = await SendWithKeyAsync(HttpMethod.Put, EnvPath, key, body);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Empty(_upstreamRequests);
    }

    private const string AppPath = "/proxy/api.bunny.net/mc/apps/app-1";

    /// <summary>Upstream app with two containers holding secrets; PUT echoes a stored app back.</summary>
    private void AppWithSecretsUpstream() => _upstream = request =>
        request.Method == HttpMethod.Get
            ? Json("""{"id":"app-1","containerTemplates":[{"id":"c-web","name":"web","environmentVariables":[{"name":"DB_TOKEN","value":"web-secret-1"}]},{"id":"c-job","name":"job","environmentVariables":[{"name":"DB_TOKEN","value":"job-secret-2"}]}]}""")
            : Json("""{"id":"app-1","containerTemplates":[{"id":"c-web","name":"web","environmentVariables":[{"name":"DB_TOKEN","value":"web-secret-1"},{"name":"NEW","value":"new-secret-3"}]}]}""");

    [Fact]
    public async Task AppUpdate_PlaceholdersKeepTheirContainersValues_AndTheAnswerIsRedacted()
    {
        AppWithSecretsUpstream();
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.manage");

        // A read app sent back: the web container by id, the job container by name only, in any property case.
        var response = await SendWithKeyAsync(HttpMethod.Put, AppPath, key, """
            {"name":"app","containerTemplates":[
              {"id":"c-web","name":"web","imageTag":"v2","environmentVariables":[{"name":"DB_TOKEN","value":"[redacted by White Rabbit]"},{"name":"NEW","value":"new-secret-3"}]},
              {"Name":"job","EnvironmentVariables":[{"Name":"DB_TOKEN","Value":"[redacted by White Rabbit]"}]}]}
            """);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("https://api.bunny.net/mc/apps/app-1", _upstreamRequests[0].RequestUri!.ToString());
        Assert.Equal(HttpMethod.Put, _upstreamRequests[1].Method);
        var sent = _upstreamBodies[1];
        Assert.DoesNotContain("[redacted by White Rabbit]", sent);
        var containers = JsonNode.Parse(sent)!["containerTemplates"]!.AsArray();
        Assert.Equal("web-secret-1", (string?)containers[0]!["environmentVariables"]![0]!["value"]);
        Assert.Equal("new-secret-3", (string?)containers[0]!["environmentVariables"]![1]!["value"]);
        Assert.Equal("job-secret-2", (string?)containers[1]!["EnvironmentVariables"]![0]!["Value"]);
        Assert.Equal("v2", (string?)containers[0]!["imageTag"]);
        Assert.DoesNotContain("web-secret-1", body);
        Assert.DoesNotContain("new-secret-3", body);
    }

    [Fact]
    public async Task AppUpdate_WithoutPlaceholders_IsForwardedUnchanged_WithoutReadingFirst()
    {
        AppWithSecretsUpstream();
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.manage");
        var app = """{"name":"app","containerTemplates":[{"name":"web","environmentVariables":[{"name":"A","value":"b"}]}]}""";

        Assert.Equal(HttpStatusCode.OK, (await SendWithKeyAsync(HttpMethod.Put, AppPath, key, app)).StatusCode);

        Assert.Equal(HttpMethod.Put, Assert.Single(_upstreamRequests).Method);
        Assert.Equal(JsonNode.Parse(app)!.ToJsonString(), JsonNode.Parse(_upstreamBodies[0])!.ToJsonString());
    }

    [Theory]
    [InlineData("""{"containerTemplates":[{"name":"other","environmentVariables":[{"name":"DB_TOKEN","value":"[redacted by White Rabbit]"}]}]}""")]
    [InlineData("""{"containerTemplates":[{"id":"c-web","environmentVariables":[{"name":"OTHER","value":"[redacted by White Rabbit]"}]}]}""")]
    [InlineData("""{"containerTemplates":[{"id":"c-web","environmentVariables":[{"name":"DB_TOKEN","value":"x","Value":"[redacted by White Rabbit]"}]}]}""")]
    [InlineData("""{"name":"[redacted by White Rabbit]"}""")]
    public async Task AppUpdate_PlaceholderThatCannotBeRestored_IsRefused(string app)
    {
        AppWithSecretsUpstream();
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.manage");

        var response = await SendWithKeyAsync(HttpMethod.Put, AppPath, key, app);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("redacted_value_unknown", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.DoesNotContain(_upstreamRequests, r => r.Method == HttpMethod.Put);
    }

    [Fact]
    public async Task AppUpdate_WhenTheCurrentAppCannotBeRead_NothingIsWritten()
    {
        _upstream = _ => Json("""{"error":"nope"}""", HttpStatusCode.NotFound);
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.manage");

        var response = await SendWithKeyAsync(HttpMethod.Put, AppPath, key,
            """{"containerTemplates":[{"id":"c-web","environmentVariables":[{"name":"DB_TOKEN","value":"[redacted by White Rabbit]"}]}]}""");

        Assert.Equal(HttpStatusCode.BadGateway, response.StatusCode);
        Assert.DoesNotContain(_upstreamRequests, r => r.Method == HttpMethod.Put);
    }

    [Fact]
    public async Task AppCreate_AnswerIsRedacted()
    {
        _upstream = _ => Json("""{"id":"app-9","containerTemplates":[{"id":"c","environmentVariables":[{"name":"K","value":"create-secret-4"}]}]}""", HttpStatusCode.Created);
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.manage");

        var response = await SendWithKeyAsync(HttpMethod.Post, "/proxy/api.bunny.net/mc/apps", key, """{"name":"preview-42"}""");

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.DoesNotContain("create-secret-4", body);
        Assert.Contains("app-9", body);
    }

    [Theory]
    [InlineData("GET", "/proxy/api.bunny.net/database/v2/databases", "db.read")]
    [InlineData("GET", "/proxy/api.bunny.net/database/v1/config", "db.read")]
    [InlineData("PUT", "/proxy/api.bunny.net/database/v2/databases/db-1/auth/generate", "db.token")]
    [InlineData("GET", "/proxy/api.bunny.net/mc/apps", "mc.read")]
    [InlineData("POST", "/proxy/api.bunny.net/mc/apps/app-1/restart", "mc.deploy")]
    [InlineData("PUT", "/proxy/api.bunny.net/mc/apps/app-1/containers/c-api/env", "mc.env")]
    [InlineData("POST", "/proxy/api.bunny.net/mc/apps", "mc.manage")]
    [InlineData("PUT", "/proxy/api.bunny.net/mc/apps/app-1", "mc.manage")]
    [InlineData("DELETE", "/proxy/api.bunny.net/mc/apps/app-1", "mc.manage")]
    public async Task NewOperations_NeedTheirOwnCapability(string method, string path, string capability)
    {
        var others = new[] { "db.read", "db.token", "mc.read", "mc.deploy", "mc.env", "mc.manage" }.Where(c => c != capability).ToArray();
        var without = await CredentialAsync(await HumanSessionAsync(), others);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendWithKeyAsync(new HttpMethod(method), path, without, method is "GET" or "DELETE" ? null : "{}")).StatusCode);

        var with = await CredentialAsync(await HumanSessionAsync(), capability);
        Assert.Equal(HttpStatusCode.OK, (await SendWithKeyAsync(new HttpMethod(method), path, with, method is "GET" or "DELETE" ? null : "{}")).StatusCode);
    }

    [Theory]
    [InlineData("GET", "/proxy/api.bunny.net/mc/log/forwarding")]
    [InlineData("GET", "/proxy/api.bunny.net/mc/registries/7")]
    [InlineData("DELETE", "/proxy/api.bunny.net/mc/registries/7")]
    [InlineData("DELETE", "/proxy/api.bunny.net/mc/apps/app-1/volumes/v-1")]
    [InlineData("POST", "/proxy/api.bunny.net/database/v1/groups/g-1/auth/generate")]
    [InlineData("POST", "/proxy/api.bunny.net/database/v2/databases")]
    [InlineData("DELETE", "/proxy/api.bunny.net/database/v2/databases/db-1")]
    [InlineData("GET", "/proxy/api.bunny.net/dnszone")]
    public async Task DeliberatelyUnsupportedOperations_AreNotFound(string method, string path)
    {
        var key = await CredentialAsync(await HumanSessionAsync(), "mc.read", "mc.deploy", "mc.env", "mc.manage", "db.read", "db.token");
        Assert.Equal(HttpStatusCode.NotFound, (await SendWithKeyAsync(new HttpMethod(method), path, key, method is "GET" or "DELETE" ? null : "{}")).StatusCode);
        Assert.Empty(_upstreamRequests);
    }

    private Task<HttpResponseMessage> SendWithKeyAsync(HttpMethod method, string path, string accessKey, string? jsonBody)
    {
        var request = new HttpRequestMessage(method, path);
        request.Headers.Add("AccessKey", accessKey);
        if (jsonBody is not null) request.Content = new StringContent(jsonBody, System.Text.Encoding.UTF8, "application/json");
        return _client.SendAsync(request);
    }

}

public class CliFederationBunnyKeyTests : CliFederationTests
{
    private const string NewKey = "bnyscpd_new-scoped-key-abcdef0123456789";

    private static object ScopedKey(string apiKey = NewKey, DateTime? expires = null) => new
    {
        api_key = apiKey,
        key_id = "Xz5aBGyJ4ld7",
        expires_utc = expires,
        bunny_user_id = "11111111-2222-3333-4444-555555555555",
        bunny_account_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    };

    /// <summary>bunny refuses scoped keys without "Grant all" on the scoped key list; everything else answers OK.</summary>
    private void ScopedKeysCannotListKeys() => _upstream = r => r.RequestUri!.AbsolutePath == "/apikey/scoped"
        ? new HttpResponseMessage(HttpStatusCode.Unauthorized)
        : new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"ok":true}""") };

    [Fact]
    public async Task SetKey_IsUsedUpstream_AndNeverEchoedOrAudited()
    {
        ScopedKeysCannotListKeys();
        var human = await HumanSessionAsync();
        var expires = new DateTime(2030, 1, 2, 3, 4, 5, DateTimeKind.Utc);
        var response = await SendAsync(HttpMethod.Put, "/api/admin/bunny-key", human, ScopedKey(expires: expires));
        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        Assert.Empty(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        _upstreamRequests.Clear();

        Assert.Equal(HttpStatusCode.OK, (await ProxyAsync(await CredentialAsync(human, "statistics.read"), "/proxy/api.bunny.net/statistics")).StatusCode);
        Assert.Equal(NewKey, Assert.Single(_upstreamRequests).Headers.GetValues("AccessKey").Single());

        var whoami = await GetJsonAsync("/api/cli/whoami", human);
        Assert.Equal("scoped", whoami.GetProperty("bunny_key").GetString());
        Assert.Equal("Xz5aBGyJ4ld7", whoami.GetProperty("bunny_key_id").GetString());
        Assert.Equal(expires, whoami.GetProperty("bunny_key_expires_at").GetDateTime().ToUniversalTime());

        Assert.Contains(await SecurityEventsAsync(), e => (string?)e["EventType"] == "admin.bunny_key.set" && (string?)e["Outcome"] == "allowed");
        await AssertNoSecretsInAuditAsync(NewKey);
        await using var connection = _db.Factory.Create();
        await connection.OpenAsync(TestContext.Current.CancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT BunnyApiKey FROM Users";
        Assert.DoesNotContain(NewKey, (string)(await command.ExecuteScalarAsync(TestContext.Current.CancellationToken))!);
    }

    [Fact]
    public async Task AccountKey_IsRefused()
    {
        var human = await HumanSessionAsync();
        var response = await SendAsync(HttpMethod.Put, "/api/admin/bunny-key", human, ScopedKey("real-new-bunny-key-abcdef0123456789"));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("account_key_not_accepted", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Empty(_upstreamRequests);
    }

    [Fact]
    public async Task ScopedKeyThatGrantsAll_IsRefused()
    {
        var human = await HumanSessionAsync(); // the default upstream answers OK, also to the scoped key list
        var response = await SendAsync(HttpMethod.Put, "/api/admin/bunny-key", human, ScopedKey());
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("scoped_key_grants_all", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Equal(NewKey, Assert.Single(_upstreamRequests).Headers.GetValues("AccessKey").Single());
        Assert.Equal("account", (await GetJsonAsync("/api/cli/whoami", human)).GetProperty("bunny_key").GetString());
    }

    [Fact]
    public async Task User_IsAnsweredLocally_WithAScopedKey()
    {
        ScopedKeysCannotListKeys();
        var human = await HumanSessionAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Put, "/api/admin/bunny-key", human, ScopedKey())).StatusCode);
        _upstreamRequests.Clear();

        var response = await ProxyAsync(await CredentialAsync(human, "account.read"), "/proxy/api.bunny.net/user");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var user = JsonNode.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken))!.AsObject();
        Assert.Equal(["AccountId", "Id"], user.Select(p => p.Key).Order());
        Assert.Equal("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", user["AccountId"]!.GetValue<string>());
        Assert.Empty(_upstreamRequests);
    }

    [Fact]
    public async Task BunnyRefusingTheKey_IsExplained()
    {
        var human = await HumanSessionAsync();
        _upstream = _ => new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("""{"Message":"Authorization has been denied"}""") };
        var response = await ProxyAsync(await CredentialAsync(human, "statistics.read"), "/proxy/api.bunny.net/statistics");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("bunny_key_rejected", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Contains(await SecurityEventsAsync(), e => (string?)e["Reason"] == "bunny_key_rejected" && e["UpstreamStatus"] is 401L);
    }

    [Fact]
    public async Task RemoveKey_ProxyThenRefuses()
    {
        var human = await HumanSessionAsync();
        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(HttpMethod.Delete, "/api/admin/bunny-key", human)).StatusCode);
        var whoami = await GetJsonAsync("/api/cli/whoami", human);
        Assert.False(whoami.GetProperty("has_bunny_key").GetBoolean());
        Assert.False(whoami.TryGetProperty("bunny_key", out _));

        var response = await ProxyAsync(await CredentialAsync(human, "statistics.read"), "/proxy/api.bunny.net/statistics");
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Contains("bunny_api_key_not_configured", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Empty(_upstreamRequests);
    }

    [Theory]
    [InlineData("""{"api_key":""}""")]
    [InlineData("""{"api_key":"bnyscpd_has space"}""")]
    [InlineData("""{"api_key":"bnyscpd_abc"}""")]
    [InlineData("""{"api_key":"bnyscpd_abc","key_id":"x/y","bunny_user_id":"u","bunny_account_id":"a"}""")]
    [InlineData("""{}""")]
    public async Task SetKey_Invalid_IsRejected(string body)
    {
        var human = await HumanSessionAsync();
        var request = new HttpRequestMessage(HttpMethod.Put, "/api/admin/bunny-key") { Content = new StringContent(body, System.Text.Encoding.UTF8, "application/json") };
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", human);
        Assert.Equal(HttpStatusCode.BadRequest, (await _client.SendAsync(request, TestContext.Current.CancellationToken)).StatusCode);
        Assert.Empty(_upstreamRequests);
    }

    [Fact]
    public async Task WorkloadSession_CannotSetOrRemoveTheKey()
    {
        await CreateBindingAsync(await HumanSessionAsync(), GitHubBinding());
        var workload = (await ExchangeAsync(GitHubToken())).Body.GetProperty("access_token").GetString()!;

        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Put, "/api/admin/bunny-key", workload, ScopedKey())).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Delete, "/api/admin/bunny-key", workload)).StatusCode);
        var whoami = await GetJsonAsync("/api/cli/whoami", workload);
        Assert.True(whoami.GetProperty("has_bunny_key").GetBoolean());
        Assert.False(whoami.TryGetProperty("bunny_key_id", out _));
    }
}

public class CliFederationAuditTests : CliFederationTests
{
    [Fact]
    public async Task Audit_ListsTheOwnersEventsIncludingTheirWorkloads_NewestFirst()
    {
        var human = await HumanSessionAsync();
        var (_, created) = await CreateBindingAsync(human, GitHubBinding());
        var workload = (await ExchangeAsync(GitHubToken())).Body.GetProperty("access_token").GetString()!;
        await ProxyAsync(await CredentialAsync(workload), "/proxy/api.bunny.net/statistics");

        var events = (await GetJsonAsync("/api/admin/audit", human)).EnumerateArray().ToList();

        var types = events.Select(e => e.GetProperty("event_type").GetString()).ToList();
        Assert.Equal("proxy.request", types[0]);
        Assert.Contains("admin.binding.create", types);
        Assert.Contains("cli.exchange", types);
        var proxy = events[0];
        Assert.Equal("activout/rabbit-ci-test", proxy.GetProperty("repository").GetString());
        Assert.Equal(created.GetProperty("id").GetInt64(), proxy.GetProperty("binding_id").GetInt64());
        Assert.False(proxy.TryGetProperty("user_id", out _));
        Assert.True(events.Select(e => e.GetProperty("id").GetInt64()).SequenceEqual(events.Select(e => e.GetProperty("id").GetInt64()).OrderDescending()));
    }

    [Fact]
    public async Task Audit_FiltersByBindingSinceAndLimit()
    {
        var human = await HumanSessionAsync();
        var (_, created) = await CreateBindingAsync(human, GitHubBinding());
        var bindingId = created.GetProperty("id").GetInt64();
        await ExchangeAsync(GitHubToken());

        var byBinding = (await GetJsonAsync($"/api/admin/audit?binding_id={bindingId}", human)).EnumerateArray().ToList();
        Assert.NotEmpty(byBinding);
        Assert.All(byBinding, e => Assert.Equal(bindingId, e.GetProperty("binding_id").GetInt64()));

        Assert.Single((await GetJsonAsync("/api/admin/audit?limit=1", human)).EnumerateArray());
        var future = Uri.EscapeDataString(DateTime.UtcNow.AddMinutes(5).ToString("O"));
        Assert.Empty((await GetJsonAsync($"/api/admin/audit?since={future}", human)).EnumerateArray());

        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/api/admin/audit?limit=0", human)).StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, (await SendAsync(HttpMethod.Get, "/api/admin/audit?limit=501", human)).StatusCode);
    }

    [Fact]
    public async Task Audit_ShowsOnlyTheCallersOwnEvents()
    {
        var human = await HumanSessionAsync();
        await CreateBindingAsync(human, GitHubBinding());
        var other = await HumanSessionAsync("other@" + WhiteRabbitFactory.AllowedDomain);

        var events = (await GetJsonAsync("/api/admin/audit", other)).EnumerateArray().ToList();
        Assert.DoesNotContain(events, e => e.GetProperty("event_type").GetString() == "admin.binding.create");
    }

    [Fact]
    public async Task Audit_WorkloadSessionCannotReadIt()
    {
        await CreateBindingAsync(await HumanSessionAsync(), GitHubBinding());
        var workload = (await ExchangeAsync(GitHubToken())).Body.GetProperty("access_token").GetString()!;
        Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(HttpMethod.Get, "/api/admin/audit", workload)).StatusCode);
    }
}
