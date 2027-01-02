using System.Data.Common;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.RateLimiting;
using Nordray.WhiteRabbit.Bunny;
using Nordray.WhiteRabbit.Core.Access;
using Nordray.WhiteRabbit.Core.Services;
using Nordray.WhiteRabbit.Infrastructure;
using Nordray.WhiteRabbit.Infrastructure.Database;
using Nordray.WhiteRabbit.Infrastructure.Encryption;
using Nordray.WhiteRabbit.Core;
using Nordray.WhiteRabbit.Core.Sites;
using Nordray.WhiteRabbit.Proxy;
using Nordray.WhiteRabbit.Web;
using Nordray.WhiteRabbit.Web.Cli;
using Nordray.WhiteRabbit.Web.Proxy;
using Nordray.WhiteRabbit.Web.DataProtection;
using System.Threading.RateLimiting;
using Yarp.ReverseProxy.Configuration;
using Yarp.ReverseProxy.Forwarder;
using Yarp.ReverseProxy.Model;
using Yarp.ReverseProxy.Transforms;

var builder = WebApplication.CreateBuilder(args);

// Secrets are never stored in appsettings files. All sensitive values must be
// supplied as WhiteRabbit_* environment variables (__ maps to : in config hierarchy).
// Example: WhiteRabbit_Mailjet__ApiKey=xxx  →  Mailjet:ApiKey
builder.Configuration.AddEnvironmentVariables(prefix: "WhiteRabbit_");

var configuration = builder.Configuration;

// --- Infrastructure (DB, email, login codes, audit) ---
builder.Services.AddInfrastructure(configuration);

// Create the registry before DI is built so we can use it to generate YARP routes.
var bunnyRegistry = new BunnyOperationRegistry();
builder.Services.AddSingleton(bunnyRegistry);

// --- Data Protection ---
// The key ring protects the stored Bunny API keys, so it lives in the database (encrypted with
// DataProtection:EncryptionKey) instead of the container's file system, which is lost on replacement.
// The application name is fixed so keys stay valid when the content root or container path changes.
builder.Services.AddDataProtection().SetApplicationName("Nordray.WhiteRabbit");
builder.Services.AddSingleton<KeyRingVerifier>();
builder.Services.AddOptions<KeyManagementOptions>().Configure<IServiceProvider>((keys, services) =>
{
    keys.XmlRepository = new DatabaseKeyRing(services);
    keys.XmlEncryptor = new KeyRingEncryptor(services.GetRequiredService<KeyRingEncryption>());
});

// --- rabbit CLI: sessions, CI federation, virtual credentials ---
builder.Services.Configure<CliOptions>(configuration.GetSection("Cli"));
builder.Services.Configure<FederationOptions>(configuration.GetSection("Federation"));
builder.Services.AddHttpClient("oidc-metadata", c => c.Timeout = TimeSpan.FromSeconds(10));
builder.Services.AddSingleton<IOidcMetadataProvider, OidcMetadataProvider>();
builder.Services.AddSingleton<IdentityTokenValidator>();
builder.Services.AddScoped<CliPrincipalResolver>();
builder.Services.AddScoped<SecurityAudit>();
builder.Services.AddSingleton<BunnyProxyGate>();
builder.Services.AddSingleton<ProxyRequestBodyPolicy>();
builder.Services.AddMemoryCache();
builder.Services.Configure<SitesOptions>(configuration.GetSection("Sites"));
builder.Services.AddSingleton<ScopePolicy>();
builder.Services.AddHttpContextAccessor();

// --- Authentication ---
// Cookie for the email-code sign-in pages and /cli/login; CliSession for White Rabbit session tokens (wrs_…) on the
// CLI and admin API. A policy scheme picks one per request.
// Virtual credentials (AccessKey: wrk_…) are not an authentication scheme: only BunnyProxyGate accepts them.
builder.Services.AddAuthentication(options =>
{
    options.DefaultScheme = "SmartScheme";
    options.DefaultChallengeScheme = CookieAuthenticationDefaults.AuthenticationScheme;
})
.AddPolicyScheme("SmartScheme", "Cookie or CLI session", options =>
{
    // White Rabbit sessions (wrs_…) are accepted only on the CLI and admin API. Everywhere else the
    // allow-list-validated cookie is required, whatever Authorization header the request carries. The Bunny proxy
    // authenticates virtual credentials itself (BunnyProxyGate).
    options.ForwardDefaultSelector = ctx =>
        (ctx.Request.Path.StartsWithSegments("/api/cli", StringComparison.OrdinalIgnoreCase)
         || ctx.Request.Path.StartsWithSegments("/api/admin", StringComparison.OrdinalIgnoreCase))
        && CliSessionAuthenticationHandler.Carries(ctx.Request) ? CliSessionAuthenticationHandler.SchemeName
        : CookieAuthenticationDefaults.AuthenticationScheme;
})
.AddCookie(CookieAuthenticationDefaults.AuthenticationScheme, options =>
{
    options.LoginPath = "/login";
    options.Cookie.Name = "WhiteRabbit.Session";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    options.ExpireTimeSpan = TimeSpan.FromHours(8);
    // Removing an address from the sign-in allow-list ends its existing sessions on their next request.
    options.Events.OnValidatePrincipal = async ctx =>
    {
        var policy = ctx.HttpContext.RequestServices.GetRequiredService<SignInPolicy>();
        if (!policy.IsAllowed(ctx.Principal?.FindFirstValue(ClaimTypes.Email)))
        {
            ctx.RejectPrincipal();
            await ctx.HttpContext.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
        }
    };
})
.AddScheme<AuthenticationSchemeOptions, CliSessionAuthenticationHandler>(CliSessionAuthenticationHandler.SchemeName, null);

builder.Services.AddAuthorization(options =>
{
    // The CLI API accepts only White Rabbit session tokens: never cookies or virtual credentials.
    options.AddPolicy(CliEndpoints.SessionPolicy, policy => policy
        .AddAuthenticationSchemes(CliSessionAuthenticationHandler.SchemeName)
        .RequireAuthenticatedUser());
    // Binding administration additionally requires an interactive human session; CI sessions are refused.
    options.AddPolicy(CliEndpoints.HumanPolicy, policy => policy
        .AddAuthenticationSchemes(CliSessionAuthenticationHandler.SchemeName)
        .RequireAuthenticatedUser()
        .RequireClaim(CliSessionAuthenticationHandler.PrincipalTypeClaim, Nordray.WhiteRabbit.Core.Models.PrincipalTypes.Human));
});

// --- Client address ---
// Bunny's edge sits in front of the container and appends the caller's address to X-Forwarded-For; its addresses
// are not a fixed set, so any proxy is trusted for exactly one hop (the right-most entry, which the edge wrote).
// ponytail: safe only while the container is reachable solely through the Bunny edge; pin KnownIPNetworks if not.
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    options.ForwardLimit = 1;
    options.KnownIPNetworks.Clear();
    options.KnownProxies.Clear();
});

// --- Rate limiting ---
builder.Services.AddRateLimiter(opts =>
{
    // Login code requests and verification, per client address: a shared window would let one caller lock
    // everyone out. Per-address and per-code limits in LoginCodeService sit behind these.
    opts.AddPolicy("login", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 20, Window = TimeSpan.FromHours(1), QueueLimit = 0 }));
    // Stricter limit on code verification to prevent brute-force of 6-digit codes.
    opts.AddPolicy("login-verify", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(15), QueueLimit = 0 }));

    // Token exchange and the CLI API, per client address.
    opts.AddPolicy(CliEndpoints.ExchangeRateLimit, ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
    opts.AddPolicy(CliEndpoints.ApiRateLimit, ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 300, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));

    opts.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
});

// --- YARP routes and clusters ---

string[] RemoteIdentityHeaders = ["X-Remote-User", "X-Remote-Groups", "X-Remote-Extra"];

// One YARP route per registered bunny operation. Metadata carries the capability
// and credential requirements so the proxy pipeline can enforce them without
// re-doing the registry lookup at request time.
var bunnyRoutes = bunnyRegistry.GetAll().Select(op => new RouteConfig
{
    RouteId = $"bunny.{op.OperationId}",
    ClusterId = "bunny",
    Match = new RouteMatch
    {
        Path = op.IncomingPathTemplate,
        Methods = [op.IncomingMethod],
    },
    Metadata = new Dictionary<string, string>
    {
        ["Capability"]   = op.RequiredCapability ?? "",
        ["AuthOnly"]     = op.RequiresAuthenticationOnly ? "true" : "false",
        ["CredentialKind"] = op.CredentialKind.ToString(),
        ["Redact"] = string.Join(';', op.RedactJsonFields),
        [ProxyRequestBodyPolicy.RestoreMetadataKey] = op.RestoreRedactedEnvironmentFrom ?? "",
        [ProxyRequestBodyPolicy.RestoreAppMetadataKey] = op.RestoreRedactedAppEnvironmentFrom ?? "",
        [ProxyRequestBodyPolicy.AllowedFieldsMetadataKey] = string.Join(';', op.AllowedBodyFields ?? []),
        ["SiteResource"] = op.SiteResource.ToString(),
        ["SiteAllowedBodyFields"] = string.Join(';', op.SiteAllowedBodyFields ?? []),
        ["AppResource"] = op.AppResource.ToString(),
        ["AppCapability"] = op.AppCapability ?? "",
        ["WorkloadVisible"] = string.Join(';', op.WorkloadVisibleJsonFields ?? []),
    },
}).ToList();

var bunnyCluster = new ClusterConfig
{
    ClusterId = "bunny",
    Destinations = new Dictionary<string, DestinationConfig>
    {
        ["primary"] = new() { Address = "https://api.bunny.net" },
    },
};

builder.Services.AddReverseProxy()
    .LoadFromMemory(bunnyRoutes, [bunnyCluster])
    .AddTransforms(ctx =>
    {
        // Bunny: strip /proxy/api.bunny.net prefix, remove inbound credential and
        // identity headers, set Host, and inject the user's AccessKey that the
        // pipeline middleware stored in Items.
        if (ctx.Route.RouteId.StartsWith("bunny.", StringComparison.Ordinal))
        {
            var siteResource = ctx.Route.Metadata?.GetValueOrDefault("SiteResource");
            var appResource = ctx.Route.Metadata?.GetValueOrDefault("AppResource");
            var storageFile = siteResource == nameof(SiteResource.StorageFile);
            if (!storageFile) ctx.AddPathRemovePrefix("/proxy/api.bunny.net");
            // Same list as the rabbit CLI forwarder: no caller credential or identity reaches bunny.
            foreach (var header in (string[])["AccessKey", "Authorization", "Cookie", "Proxy-Authorization", .. RemoteIdentityHeaders])
                ctx.AddRequestHeaderRemove(header);
            ctx.AddRequestTransform(transform =>
            {
                var http = transform.HttpContext;
                if (storageFile)
                {
                    // /proxy/storage/<host>/<zone>/<path> goes to https://<the zone's own region host>/<zone>/<path>,
                    // as ScopePolicy built and checked it.
                    if (http.Items[ScopePolicy.StorageUriItem] is not Uri uri)
                        throw new InvalidOperationException("Storage request without a checked storage URI.");
                    transform.ProxyRequest.RequestUri = uri;
                    transform.ProxyRequest.Headers.Host = uri.Host;
                }
                else
                {
                    transform.ProxyRequest.Headers.Host = "api.bunny.net";
                }
                if (http.Items[BunnyProxyGate.AccessKeyItem] is string apiKey)
                    transform.ProxyRequest.Headers.TryAddWithoutValidation("AccessKey", apiKey);
                return ValueTask.CompletedTask;
            });

            // bunny.net refusing the injected key says nothing to the caller on its own: say which key and what to do.
            // (A storage request carries the zone's password, not the owner's key.)
            if (!storageFile) ctx.AddResponseTransform(async transform =>
            {
                if (transform.ProxyResponse?.StatusCode != System.Net.HttpStatusCode.Unauthorized) return;
                var http = transform.HttpContext;
                http.Items[ProxyRequestBodyPolicy.UpstreamStatusItem] = 401;
                http.Items[ProxyRequestBodyPolicy.LocalReasonItem] = "bunny_key_rejected";
                transform.SuppressResponseBody = true;
                http.Response.Headers.Remove("Content-Encoding");
                var bytes = """{"error":"bunny_key_rejected","detail":"bunny.net refused the key White Rabbit holds for this account: it may have expired or been deleted. The owner runs rabbit admin key set."}"""u8.ToArray();
                http.Response.ContentType = "application/json";
                http.Response.ContentLength = bytes.Length;
                await http.Response.Body.WriteAsync(bytes, http.RequestAborted);
            });

            // Operations whose responses carry secrets the capability does not cover (e.g. environment variable
            // values): the upstream body is read uncompressed, the listed fields replaced, and only then returned.
            // A successful response that cannot be parsed is not passed through.
            var redact = ctx.Route.Metadata?.GetValueOrDefault("Redact") is { Length: > 0 } fields
                ? fields.Split(';', StringSplitOptions.RemoveEmptyEntries)
                : [];
            // Lists reached within a site or app scope are filtered in the same pass, so they get the transform too.
            var filtersList = siteResource is nameof(SiteResource.PullZoneList) or nameof(SiteResource.StorageZoneList)
                || appResource == nameof(AppResource.AppList);
            var workloadVisible = ctx.Route.Metadata?.GetValueOrDefault("WorkloadVisible") is { Length: > 0 } visible
                ? visible.Split(';', StringSplitOptions.RemoveEmptyEntries)
                : [];
            if (redact.Length > 0 || filtersList || workloadVisible.Length > 0)
            {
                ctx.AddRequestHeaderRemove("Accept-Encoding");
                ctx.AddResponseTransform(async transform =>
                {
                    if (transform.ProxyResponse is null || !transform.ProxyResponse.IsSuccessStatusCode)
                        return;
                    var body = await transform.ProxyResponse.Content.ReadAsStringAsync(transform.HttpContext.RequestAborted);
                    var redacted = JsonRedaction.Redact(body, redact);
                    // A CI workload sees only the fields it needs.
                    if (redacted is not null && workloadVisible.Length > 0 && transform.HttpContext.Items[BunnyProxyGate.WorkloadItem] is true)
                        redacted = JsonRedaction.KeepOnly(redacted, workloadVisible);
                    // A zone list reached through the sites.* capabilities shows only the caller's site zones.
                    if (redacted is not null && siteResource is nameof(SiteResource.PullZoneList) or nameof(SiteResource.StorageZoneList)
                        && transform.HttpContext.Items[BunnyProxyGate.SiteAccessItem] is SiteAccess access)
                        redacted = SiteResponses.Filter(redacted, name => SiteScope.Allows(access.Scope, name));
                    // An app-scoped caller's app list shows only its apps.
                    if (redacted is not null && appResource == nameof(AppResource.AppList)
                        && transform.HttpContext.Items[BunnyProxyGate.AppAccessItem] is AppAccess apps)
                        redacted = SiteResponses.Filter(redacted, name => AppScope.Allows(apps.Scope, name));
                    var response = transform.HttpContext.Response;
                    transform.SuppressResponseBody = true;
                    response.Headers.Remove("Content-Encoding");
                    if (redacted is null)
                    {
                        // Bunny answered; White Rabbit refuses to pass the answer on. The audit keeps both.
                        transform.HttpContext.Items[ProxyRequestBodyPolicy.UpstreamStatusItem] = (int)transform.ProxyResponse.StatusCode;
                        transform.HttpContext.Items[ProxyRequestBodyPolicy.LocalReasonItem] = "response_not_redactable";
                        response.StatusCode = StatusCodes.Status502BadGateway;
                        redacted = "{\"error\":\"response_not_redactable\"}";
                    }
                    var bytes = System.Text.Encoding.UTF8.GetBytes(redacted);
                    response.ContentType = "application/json";
                    response.ContentLength = bytes.Length;
                    await response.Body.WriteAsync(bytes, transform.HttpContext.RequestAborted);
                });
            }
        }
    });

// Replace the default YARP HTTP client factory so outbound bunny connections
// are pinned to ISRG Root X1 and X2 (Let's Encrypt's roots, used by api.bunny.net and Bunny Storage).
builder.Services.AddSingleton<IForwarderHttpClientFactory, BunnyHttpClientFactory>();

// --- UI ---
builder.Services.AddRazorPages();

// -----------------------------------------------------------------------
var app = builder.Build();
// -----------------------------------------------------------------------

// Fail fast on a missing or malformed DataProtection:EncryptionKey, before anything is written.
app.Services.GetRequiredService<KeyRingEncryption>();

var signInPolicy = app.Services.GetRequiredService<SignInPolicy>();
if (!signInPolicy.AllowsAnyone)
    app.Logger.LogWarning("Access:AllowedEmails and Access:AllowedDomains are empty: nobody can sign in.");

// The libSQL provider blocks a thread-pool thread while it opens a connection, so the pool's starting size matters
// under bursts. ProcessorCount follows a container's CPU limit, unlike nproc.
ThreadPool.GetMinThreads(out var minWorkerThreads, out var minIoThreads);
app.Logger.LogInformation(
    "{ProcessorCount} processors; thread pool minimum {MinWorkerThreads} worker and {MinIoThreads} I/O threads",
    Environment.ProcessorCount, minWorkerThreads, minIoThreads);


// Ensure the database schema exists before serving requests
await app.Services.GetRequiredService<DatabaseInitializer>().InitializeAsync();
// Refuse to start with a key that cannot read the stored key ring, or with stored Bunny keys but no key ring:
// either would make every stored Bunny API key unreadable while the service reported itself ready.
await app.Services.GetRequiredService<KeyRingVerifier>().VerifyAsync();

app.UseForwardedHeaders();
app.UseCorrelationId();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();

// --- Health endpoints ---
// /health: the process is running. /ready: the database answers and every shipped migration is applied.
// Neither exposes connection details or exception messages.
app.MapGet("/health", () => Results.Ok(new { status = "healthy" }));
app.MapGet("/ready", async (DbConnection connection, ILogger<DatabaseMigrator> logger, CancellationToken ct) =>
{
    try
    {
        var pending = await new DatabaseMigrator(connection, logger).PendingVersionsAsync(ct);
        return pending.Count == 0
            ? Results.Ok(new { status = "ready" })
            : Results.Json(new { status = "not_ready", reason = "migrations_pending" }, statusCode: StatusCodes.Status503ServiceUnavailable);
    }
    catch (Exception ex) when (ex is not OperationCanceledException)
    {
        logger.LogWarning(ex, "Readiness check failed");
        return Results.Json(new { status = "not_ready", reason = "database_unavailable" }, statusCode: StatusCodes.Status503ServiceUnavailable);
    }
});

// --- rabbit CLI and binding administration API ---
app.MapCliEndpoints();

// Any /proxy path that is not a registered Bunny operation: never forwarded, but audited like every other proxy
// decision. Registered operations are literal YARP routes, which take precedence over this catch-all.
app.Map("/proxy/{**path}", async (HttpContext ctx, SecurityAudit audit) =>
{
    await audit.RecordAsync(new Nordray.WhiteRabbit.Core.Models.SecurityEvent
    {
        EventType = "proxy.request",
        Outcome = Nordray.WhiteRabbit.Core.Models.SecurityEvent.Denied,
        Reason = "unsupported_operation",
        HttpStatus = StatusCodes.Status404NotFound,
    });
    return Results.Json(new { error = "unsupported_operation" }, statusCode: StatusCodes.Status404NotFound);
}).AllowAnonymous().WithOrder(int.MaxValue);

// --- Razor Pages ---
app.MapRazorPages();

// --- YARP (Bunny proxy) ---
// BunnyProxyGate enforces authentication (virtual credential), the sign-in allow-list, capabilities and server-side credential injection for bunny routes before YARP forwards the request.
var bunnyGate = app.Services.GetRequiredService<BunnyProxyGate>();
var bodyPolicy = app.Services.GetRequiredService<ProxyRequestBodyPolicy>();
var scopePolicy = app.Services.GetRequiredService<ScopePolicy>();
app.MapReverseProxy(proxyPipeline =>
{
    proxyPipeline.Use(async (ctx, next) =>
    {
        var route = ctx.Features.Get<IReverseProxyFeature>()?.Route;
        if (route?.Config.RouteId.StartsWith("bunny.", StringComparison.Ordinal) == true)
        {
            // After the gate (which authorises and loads the owner's key): check the body's fields and restore
            // redacted environment values.
            await bunnyGate.InvokeAsync(ctx, () => scopePolicy.InvokeAsync(ctx, route, () => bodyPolicy.InvokeAsync(ctx, route, () => next())), route);
            return;
        }

        await next();
    });
});

app.Run();

/// <summary>Exposed for WebApplicationFactory in the integration tests.</summary>
public partial class Program;
