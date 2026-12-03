using System.Net.Security;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using Yarp.ReverseProxy.Forwarder;

namespace Nordray.WhiteRabbit.Proxy;

/// <summary>
/// Replaces YARP's default IForwarderHttpClientFactory to pin outbound connections
/// to the bunny cluster against Let's Encrypt's roots: ISRG Root X1 (api.bunny.net) and ISRG Root X2
/// (the ECDSA root behind *.storage.bunnycdn.com).
/// Any other cluster would get a standard handler.
/// </summary>
public sealed class BunnyHttpClientFactory : IForwarderHttpClientFactory
{
    private static readonly X509Certificate2[] IsrgRoots = [LoadRoot("isrg-root-x1.pem"), LoadRoot("isrg-root-x2.pem")];

    private static readonly HttpMessageInvoker BunnyClient = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(15),
        SslOptions = new SslClientAuthenticationOptions
        {
            RemoteCertificateValidationCallback = ValidateAgainstIsrgRoots,
        },
    });

    private static readonly HttpMessageInvoker DefaultClient = new(new SocketsHttpHandler
    {
        UseProxy = false,
        AllowAutoRedirect = false,
        UseCookies = false,
        ConnectTimeout = TimeSpan.FromSeconds(15),
    });

    public HttpMessageInvoker CreateClient(ForwarderHttpClientContext context)
        => context.ClusterId == "bunny" ? BunnyClient : DefaultClient;

    private static X509Certificate2 LoadRoot(string file)
    {
        var asm = Assembly.GetExecutingAssembly();
        var name = asm.GetManifestResourceNames()
            .Single(n => n.EndsWith(file, StringComparison.Ordinal));
        using var stream = asm.GetManifestResourceStream(name)!;
        using var reader = new StreamReader(stream);
        return X509Certificate2.CreateFromPem(reader.ReadToEnd());
    }

    // Only the chain check is replaced (pinned root instead of the system store); a name mismatch or a missing
    // certificate is still fatal, so a certificate for another host under the same root is refused.
    internal static bool ValidateAgainstIsrgRoots(
        object? sender, X509Certificate? certificate, X509Chain? chain, SslPolicyErrors errors)
    {
        if ((errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None
            || certificate is not X509Certificate2 cert)
            return Rejected(sender, certificate, chain, errors, null);
        using var customChain = new X509Chain();
        customChain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        customChain.ChainPolicy.CustomTrustStore.AddRange(IsrgRoots);
        customChain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        // The intermediates the server sent, so the chain does not depend on downloading them.
        if (chain is not null)
            foreach (var element in chain.ChainElements)
                customChain.ChainPolicy.ExtraStore.Add(element.Certificate);
        return customChain.Build(cert) || Rejected(sender, certificate, chain, errors, customChain);
    }

    // A refused certificate only shows up as a 502 (upstream_request) otherwise. Certificates are public, so their
    // names are safe to log. ponytail: plain stderr, the validator is static; move to ILogger if this grows.
    private static bool Rejected(object? sender, X509Certificate? certificate, X509Chain? presented, SslPolicyErrors errors, X509Chain? pinned)
    {
        static string Describe(X509Chain? c) => c is null ? "-"
            : string.Join(" > ", c.ChainElements.Select(e => $"{e.Certificate.Subject} (issuer {e.Certificate.Issuer})"))
              + " status=" + string.Join(",", c.ChainStatus.Select(s => s.Status));
        Console.Error.WriteLine(
            $"warn: TLS certificate rejected host={(sender as SslStream)?.TargetHostName ?? "?"} errors={errors} " +
            $"subject={certificate?.Subject ?? "-"} presented=[{Describe(presented)}] pinned=[{Describe(pinned)}]");
        return false;
    }
}
