namespace Nordray.WhiteRabbit.Web.Proxy;

/// <summary>Settings for the Bunny Sites that callers create (<c>Sites</c> section).</summary>
public sealed class SitesOptions
{
    /// <summary>
    /// New sites' pull zones send all traffic through bunny.net's servers in the EU (<c>RoutingFilters: ["eu"]</c>).
    /// Callers can neither set nor change the routing themselves. Existing sites are left as they are.
    /// </summary>
    public bool EuOnlyRouting { get; set; }
}
