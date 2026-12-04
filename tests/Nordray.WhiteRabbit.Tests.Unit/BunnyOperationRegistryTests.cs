using Nordray.WhiteRabbit.Core;
using Nordray.WhiteRabbit.Bunny;

namespace Nordray.WhiteRabbit.Tests.Unit;

public class BunnyOperationRegistryTests
{
    private readonly BunnyOperationRegistry _registry = new();

    [Fact]
    public void FindByRequest_KnownOperation_ReturnsOperation()
    {
        var op = _registry.FindByRequest("GET", "/proxy/api.bunny.net/region");

        Assert.NotNull(op);
        Assert.Equal("core.region.list", op.OperationId);
    }

    [Fact]
    public void FindByRequest_UnknownOperation_ReturnsNull()
    {
        var op = _registry.FindByRequest("GET", "/proxy/api.bunny.net/unknown/endpoint");

        Assert.Null(op);
    }

    [Fact]
    public void FindByRequest_IsCaseInsensitiveOnMethod()
    {
        var op = _registry.FindByRequest("get", "/proxy/api.bunny.net/region");

        Assert.NotNull(op);
    }

    [Fact]
    public void FindByRequest_WrongMethod_ReturnsNull()
    {
        var op = _registry.FindByRequest("DELETE", "/proxy/api.bunny.net/region");

        Assert.Null(op);
    }

    [Fact]
    public void FindByRequest_PathParameter_Matches()
    {
        var op = _registry.FindByRequest("GET", "/proxy/api.bunny.net/pullzone/42");

        Assert.NotNull(op);
        Assert.Equal("core.pullzone.get", op.OperationId);
    }

    [Fact]
    public void FindByRequest_PathParameter_DoesNotMatchParent()
    {
        // GET /pullzone (no id) should match the list operation, not the get-by-id
        var op = _registry.FindByRequest("GET", "/proxy/api.bunny.net/pullzone");

        Assert.NotNull(op);
        Assert.Equal("core.pullzone.list", op.OperationId);
    }

    [Theory]
    [InlineData("GET",    "/proxy/api.bunny.net/region",      true,  null)]
    [InlineData("GET",    "/proxy/api.bunny.net/pullzone",     false, "sites.read")]
    [InlineData("POST",   "/proxy/api.bunny.net/pullzone",     false, "sites.manage")]
    public void FindByRequest_OperationHasCorrectAuthModel(
        string method, string path, bool expectedAuthOnly, string? expectedCapability)
    {
        var op = _registry.FindByRequest(method, path);

        Assert.NotNull(op);
        Assert.Equal(expectedAuthOnly, op.RequiresAuthenticationOnly);
        Assert.Equal(expectedCapability, op.RequiredCapability);
    }

    [Theory]
    [InlineData("GET", "/proxy/api.bunny.net/shield/shield-zones")]
    [InlineData("PATCH", "/proxy/api.bunny.net/shield/shield-zone")]
    public void Shield_IsNotInTheRegistry(string method, string path)
    {
        // Shield (WAF, rate limits, access lists) protects the account; a CI job never needs to change it.
        Assert.Null(_registry.FindByRequest(method, path));
    }

    [Fact]
    public void AllOperations_HaveEitherCapabilityOrAuthOnly()
    {
        foreach (var op in _registry.GetAll())
        {
            var hasCapability = !string.IsNullOrEmpty(op.RequiredCapability);
            var isAuthOnly = op.RequiresAuthenticationOnly;
            Assert.True(hasCapability || isAuthOnly,
                $"Operation {op.OperationId} must have either RequiredCapability or RequiresAuthenticationOnly=true");
        }
    }

    [Fact]
    public void AllOperations_TargetApiBunnyNet_OrOnlySiteFilesTargetEdgeStorage()
    {
        foreach (var op in _registry.GetAll())
        {
            if (op.SiteResource == SiteResource.StorageFile)
            {
                // Edge Storage only for the files of a site's own zone, with the zone password injected server side.
                Assert.Equal("https://storage.bunnycdn.com", op.DestinationBaseUrl);
                Assert.Equal(BunnyCredentialKind.StorageZonePassword, op.CredentialKind);
                Assert.StartsWith("sites.", op.RequiredCapability);
                continue;
            }
            Assert.True(op.DestinationBaseUrl.StartsWith("https://api.bunny.net", StringComparison.Ordinal),
                $"Operation {op.OperationId} must target https://api.bunny.net only");
            Assert.NotEqual(BunnyCredentialKind.StorageZonePassword, op.CredentialKind);
        }
    }

    [Fact]
    public void AllOperations_IncomingPath_StartsWithProxyPrefix()
    {
        foreach (var op in _registry.GetAll())
        {
            var prefix = op.SiteResource == SiteResource.StorageFile ? "/proxy/storage/" : "/proxy/api.bunny.net/";
            Assert.True(op.IncomingPathTemplate.StartsWith(prefix, StringComparison.Ordinal),
                $"Operation {op.OperationId} incoming path must be under {prefix}");
        }
    }

    [Fact]
    public void AllOperations_HaveStableUniqueOperationIds()
    {
        var ids = _registry.GetAll().Select(op => op.OperationId).ToList();
        Assert.Equal(ids.Count, ids.Distinct().Count());
    }

    [Fact]
    public void EveryCapability_NamesTheScopedKeyPermissionsItNeeds()
    {
        // Only the products White Rabbit proxies; /user (account.read) is answered locally with a scoped key.
        var known = new System.Text.RegularExpressions.Regex(
            @"^(PullZone|StorageZone|MagicContainers|Database)\.(Read|Create|Update|Delete|Purge|Statistics)$");
        foreach (var c in _registry.GetCapabilities())
        {
            Assert.All(c.BunnyPermissions, p => Assert.Matches(known, p));
            Assert.True(c.Name == "account.read" || c.BunnyPermissions.Count > 0, c.Name + " names no bunny permission");
        }
    }
}
