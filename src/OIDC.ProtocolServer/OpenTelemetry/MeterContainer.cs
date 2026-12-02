using System.Diagnostics.Metrics;
using JGUZDV.Extensions.OpenTelemetry;
using JGUZDV.OIDC.ProtocolServer.Model;

using Microsoft.Extensions.Options;

namespace OIDC.ProtocolServer.OpenTelemetry;

public class MeterContainer
{
    private readonly Meter _meter;
    private readonly Counter<int> _oidcAuthorizeClientCounter;


    public MeterContainer(IMeterFactory meterFactory, IOptions<JGUZDVOpenTelemetryOptions> options)
    {
        _meter = meterFactory.Create(new MeterOptions(options.Value.UseMeter?.MeterName ?? "oidc.protocol.server")
        {
            Version = options.Value.UseMeter?.MeterVersion
        });

        _oidcAuthorizeClientCounter = _meter.CreateCounter<int>(
            name: "oidc.protocol.server.authorize.client.count",
            description: "Counter for oidc authorize requests.");
    }

    /// <summary>
    /// customMetrics
    /// | where timestamp > ago(24h)
    /// | where name == "oidc.protocol.server.authorize.client.count"
    /// | extend oidcClientId = customDimensions.oidc_client_id
    /// </summary>
    /// <param name="clientId"></param>
    public void CountAuthorizeRequestByClient(string clientId, IEnumerable<ScopeModel> scopes)
    {        
        _oidcAuthorizeClientCounter.Add(1,
            KeyValuePair.Create("oidc_client_id", (object?)clientId),
            KeyValuePair.Create("oidc_scopes", (object?)string.Join(" ", scopes.Select(s => s.Name))));
    }
}
