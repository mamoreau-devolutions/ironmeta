using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Certificates.Server;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests;

namespace Devolutions.IronMsrpc.Certificates.Tests;

/// <summary>The clients against the test CA, in memory with NTLM, directly and through a proxy.</summary>
public sealed partial class CertificateServerTests : IDisposable
{
    private const string Name = "Example CA";
    private const string AliceName = @"EXAMPLE\alice";
    private const string Bob = @"EXAMPLE\bob";

    /// <summary>CERTSRV_E_KEY_LENGTH.</summary>
    private const uint KeyLength = 0x8009_4811;

    private static readonly NetworkCredential Alice = new("alice", "Passw0rd!", "EXAMPLE");

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    private readonly TestCertificateAuthority _ca = new TestCertificateAuthority(Name)
        .SetTemplate("User", "1.2.3.1", TemplateDecision.Issue)
        .SetTemplate("Reviewed", "1.2.3.2", TemplateDecision.Wait)
        .SetTemplate("Strict", "1.2.3.3", TemplateDecision.Deny(KeyLength));

    public void Dispose()
    {
        _key.Dispose();
        _ca.Dispose();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CertificatesOverRpc(bool ndr64)
    {
        await using var client = new CertificatePassageClient(await BindAsync(_ca.CreatePassage(), ndr64: ndr64));
        var request = Request("User");
        var issued = Issued(await client.SubmitAsync(Name, request));
        Assert.Equal((1u, "Issued"), (issued.RequestId, issued.Message));
        Assert.True(request.IsAnsweredBy(issued.Certificate));
        Assert.Equal(_ca.GetCertificate(), Assert.Single(issued.Chain));
        using (var certificate = X509CertificateLoader.LoadCertificate(issued.Certificate))
        {
            Assert.Equal(AliceName, certificate.GetNameInfo(X509NameType.SimpleName, false));
        }

        // Waits for an administrator, who issues one and refuses the other.
        for (var id = 2u; id <= 3; id++)
        {
            request = Request("Reviewed");
            var outcome = await client.SubmitAsync(Name, request);
            Assert.Equal(id, Assert.IsType<EnrollmentOutcome.Pending>(outcome).RequestId);
            Assert.Equal(outcome, await client.RetrieveAsync(Name, id));
            if (id == 2)
            {
                Assert.True(_ca.Approve(id));
                Assert.True(request.IsAnsweredBy(Issued(await client.RetrieveAsync(Name, id)).Certificate));
                Assert.True(_ca.Revoke(id));
                Assert.IsType<EnrollmentOutcome.Revoked>(await client.RetrieveAsync(Name, id));
            }
            else
            {
                Assert.True(_ca.Deny(id));
                Assert.Equal(CertificateStatus.AdminDeniedRequest, Denied(await client.RetrieveAsync(Name, id)));
            }
        }

        // Refused, with the reason.
        Assert.Equal(KeyLength, Denied(await client.SubmitAsync(Name, Request("Strict"))));
        Assert.Equal(
            CertificateStatus.UnsupportedCertType, Denied(await client.SubmitAsync(Name, Request("Missing"))));

        // Another CA, a request that is not there, and none.
        await FailsAsync(CertificateStatus.InvalidArgument, client.SubmitAsync("Other CA", Request("User")));
        await FailsAsync(CertificateStatus.PropertyEmpty, client.RetrieveAsync(Name, 99));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.RetrieveAsync(Name, 0));
        Assert.All(_ca.Requests, received => Assert.Equal(AliceName, received.Caller));
    }

    [Theory]
    [InlineData(AuthLevel.Connect)]
    [InlineData(AuthLevel.PacketIntegrity)]
    public async Task NeedsEncryption(AuthLevel level)
    {
        await using var rpc = await BindAsync(_ca.CreatePassage(), level);
        Assert.Throws<ArgumentException>(() => new CertificatePassageClient(rpc));

        // A client that sends its request all the same.
        var answer = await rpc.CallAsync(CertificateServices.ServerRequest, new CertificateCall());
        Assert.Equal(CertificateStatus.AccessDenied, answer.Status);
        Assert.Empty(_ca.Requests);
        await Assert.ThrowsAsync<ArgumentException>(
            () => CertificateAuthorityClient.ConnectAsync("server", new RpcConnectionOptions()));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OnBehalfOfSomeone(bool isRsa)
    {
        using var agent = CreateAgent(isRsa);
        await using var client = new CertificatePassageClient(await BindAsync(_ca.CreatePassage()));
        var request = Request("User").OnBehalfOf(Bob, agent);
        Assert.Equal(RequestFormat.Cms, request.Format);

        // The CA does not know the agent yet.
        Assert.Equal(CertificateStatus.SignatureRejected, Denied(await client.SubmitAsync(Name, request)));
        _ca.AddEnrollmentAgent(agent.RawData);
        var issued = Issued(await client.SubmitAsync(Name, request));
        using var certificate = X509CertificateLoader.LoadCertificate(issued.Certificate);
        Assert.Equal(Bob, certificate.GetNameInfo(X509NameType.SimpleName, false));
        var received = _ca.Requests[^1];
        Assert.Equal((AliceName, Bob), (received.Caller, received.Summary.OnBehalfOf));

        // A certificate without its key, a name that is not one, and twice.
        using var keyless = X509CertificateLoader.LoadCertificate(agent.RawData);
        Assert.Throws<ArgumentException>(() => Request("User").OnBehalfOf(Bob, keyless));
        foreach (var user in new[] { "bob", @"EXAMPLE\", @"\bob", @"EXAMPLE\bob\x", "EXAMPLE\\bob\nx" })
        {
            Assert.Throws<ArgumentException>(() => Request("User").OnBehalfOf(user, agent));
        }

        Assert.Throws<InvalidOperationException>(() => request.OnBehalfOf(AliceName, agent));
    }

    [Fact]
    public async Task CertificateForAnotherKey()
    {
        var service = new RpcService(CertificateServices.Passage).Serve(
            CertificateServices.ServerRequest,
            (_, _) => new CertificateAnswer
            {
                RequestId = 1,
                Disposition = CertificateDisposition.Issued,
                Certificate = _ca.GetCertificate(),
            });
        await using var client = new CertificatePassageClient(await BindAsync(service));
        await Assert.ThrowsAnyAsync<WireFormatException>(() => client.SubmitAsync(Name, Request("User")));

        // When only its number is known, the caller compares.
        Assert.False(Request("User").IsAnsweredBy(Issued(await client.RetrieveAsync(Name, 1)).Certificate));
    }

    [Fact]
    public async Task CertificatesAndPropertiesOverDcom()
    {
        // The client encrypts even so.
        var options = DcomOptions(null);
        options = options with { Bind = options.Bind with { AuthLevel = AuthLevel.Connect } };
        await using var client = await CertificateAuthorityClient.ConnectAsync("server", options);
        Assert.Equal(Name, client.Authority);
        await client.PingAsync();
        var info = await client.GetInfoAsync();
        Assert.Equal((CaType.EnterpriseRoot, 1u), (info.CaType, info.SigningCertificates));
        Assert.Equal(_ca.GetCertificate(), await client.GetCertificateAsync());
        var templates = await client.GetTemplatesAsync();
        Assert.Equal(new IssuedTemplate("User", "1.2.3.1"), templates[0]);
        Assert.Equal(3, templates.Count);
        var infos = await client.GetPropertyInfosAsync();
        Assert.Equal(new CaPropertyInfo(CaProperty.SigningCertificate, CaPropertyType.Binary, true, "CA cert"), infos[1]);
        Assert.Equal(1, await client.GetNumberPropertyAsync(CaProperty.SigningCertificateCount));
        Assert.Equal("ca.example.com", await client.GetTextPropertyAsync(CaProperty.DnsName));
        await FailsAsync(CertificateStatus.InvalidArgument, client.GetNumberPropertyAsync(0x7F));

        var issued = Issued(await client.SubmitAsync(Request("User")));
        Assert.Equal(_ca.GetCertificate(), Assert.Single(issued.Chain));
        Assert.Equal(issued.Certificate, Issued(await client.RetrieveAsync("6100000001")).Certificate);
        await FailsAsync(CertificateStatus.PropertyEmpty, client.RetrieveAsync("123"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.RetrieveAsync("xy"));
        Assert.Equal(2u, Assert.IsType<EnrollmentOutcome.Pending>(await client.SubmitAsync(Request("Reviewed"))).RequestId);
        Assert.True(_ca.Approve(2));
        Issued(await client.RetrieveAsync(2));
        Assert.Equal(KeyLength, Denied(await client.SubmitAsync(Request("Strict"))));

        // More than the interface has room for.
        await Assert.ThrowsAsync<ArgumentException>(() => client.SubmitAsync(Request(new string('x', 1600))));
        await using var other = await CertificateAuthorityClient.ConnectAsync("server", DcomOptions(null), "Other CA");
        await FailsAsync(CertificateStatus.InvalidArgument, other.PingAsync());
    }

    /// <summary>The policy of a gateway for a console that shows the CA and cannot ask for a certificate.</summary>
    [Fact]
    public async Task ProxyThatLetsAClientRead()
    {
        var policy = new RpcPolicy()
            .RequireAuthLevel(AuthLevel.PacketPrivacy)
            .AllowDcomRuntime()
            .AllowActivation(CertificateServices.ClsidCertRequest)
            .AllowOperations(new SyntaxId(CertificateServices.IidCertRequest2, 0), CertificateServices.Reading);
        await using var client = await CertificateAuthorityClient.ConnectAsync("server", DcomOptions(policy));
        Assert.Equal(3, (await client.GetTemplatesAsync()).Count);
        await FailsAsync(RpcStatus.ErrorAccessDenied, client.SubmitAsync(Request("User")));
        Assert.Empty(_ca.Requests);
        await client.PingAsync();
    }

    [Fact]
    public async Task ProxyThatKnowsTheTemplates()
    {
        using var agent = CreateAgent(isRsa: false);
        _ca.AddEnrollmentAgent(agent.RawData);
        var server = CreateServer(_ca.CreatePassage());
        var filter = new OwnCertificates("User", "Reviewed");
        var transport = Connect(proxy => TerminateAsync(proxy, server, filter));
        await using var client = new CertificatePassageClient(await BindAsync(transport));

        Issued(await client.SubmitAsync(Name, Request("User")));
        foreach (var refused in new[]
        {
            Request("Strict"),
            Request("User").OnBehalfOf(Bob, agent),
            new EnrollmentRequestBuilder("User").AddAttribute("SAN", "upn=bob@example.com").Sign(_key),
        })
        {
            await FailsAsync(RpcStatus.ErrorAccessDenied, client.SubmitAsync(Name, refused));
        }

        Issued(await client.RetrieveAsync(Name, 1));
        Assert.Single(_ca.Requests);
    }

    private static EnrollmentOutcome.Issued Issued(EnrollmentOutcome outcome) =>
        Assert.IsType<EnrollmentOutcome.Issued>(outcome);

    private static uint? Denied(EnrollmentOutcome outcome) =>
        Assert.IsType<EnrollmentOutcome.Denied>(outcome).Status;

    private static async Task FailsAsync(uint status, Task call) =>
        Assert.Equal(status, (await Assert.ThrowsAsync<RpcException>(() => call)).Status);

    /// <summary>A certificate with its key, in memory only.</summary>
    private static X509Certificate2 CreateAgent(bool isRsa)
    {
        using var rsa = RSA.Create(2048);
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        var request = isRsa
            ? new CertificateRequest("CN=Agent", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=Agent", ecdsa, HashAlgorithmName.SHA384);
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
    }

    private static RpcServer CreateServer(params IEnumerable<IRpcService> services) => new([.. services], Options());

    private static RpcServerOptions Options() => new()
    {
        Accounts = [Alice],
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    private static RpcConnectionOptions ClientOptions(IStreamConnector? connector = null)
    {
        var options = new RpcConnectionOptions { Credential = Alice, Package = SecurityPackage.Ntlm };
        return connector is null ? options : options with { Connector = connector };
    }

    /// <summary>The client's end of a connection in memory.</summary>
    private static StreamTransport Connect(Func<IRpcTransport, Task> serve)
    {
        var (client, other) = DuplexStream.Create();
        _ = ServeAsync();
        return new(client);

        async Task ServeAsync()
        {
            try
            {
                await serve(new StreamTransport(other));
            }
            catch (Exception)
            {
                // The client sees it.
            }
        }
    }

    private static Task<RpcClient> BindAsync(
        IRpcTransport transport, AuthLevel level = AuthLevel.PacketPrivacy, bool ndr64 = false)
    {
        var options = ClientOptions();
        options = options with { Bind = options.Bind with { AuthLevel = level, Ndr64 = ndr64 } };
        return RpcClient.BindAsync(transport, options.CreateBinder("server", CertificateServices.Passage));
    }

    private static Task<RpcClient> BindAsync(
        IRpcService service, AuthLevel level = AuthLevel.PacketPrivacy, bool ndr64 = false) =>
        BindAsync(Connect(other => CreateServer(service).ServeAsync(other)), level, ndr64);

    /// <summary>A proxy that ends the authentication of the client and opens its own to the server.</summary>
    private static Task TerminateAsync(IRpcTransport client, RpcServer server, RpcFilter filter) =>
        RpcProxy.TerminateAsync(
            client,
            async (_, interfaces, cancellationToken) =>
            {
                var options = ClientOptions();
                options = options with { Bind = options.Bind with { Interfaces = interfaces, Ndr64 = false } };
                return await RpcClient.BindAsync(
                    Connect(other => server.ServeAsync(other)),
                    options.CreateBinder("server", interfaces[0]),
                    cancellationToken);
            },
            Options(),
            filter);

    private EnrollmentRequest Request(string template) => new EnrollmentRequestBuilder(template).Sign(_key);

    /// <summary>A server of DCOM, behind a proxy with this policy if there is one.</summary>
    private RpcConnectionOptions DcomOptions(RpcPolicy? policy) => DcomOptions(_ca.CreateDcomServer(), policy);

    private static RpcConnectionOptions DcomOptions(DcomServer dcom, RpcPolicy? policy)
    {
        dcom.SetEndpoint("server", 49152);
        var server = CreateServer(dcom.CreateServices());
        return ClientOptions(new Network(
            other => policy is null ? server.ServeAsync(other) : TerminateAsync(other, server, policy.CreateFilter())));
    }

    /// <summary>Connections in memory to a server, whatever the port.</summary>
    private sealed class Network(Func<IRpcTransport, Task> serve) : IStreamConnector
    {
        public ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var (client, other) = DuplexStream.Create();
            _ = ServeAsync(new StreamTransport(other));
            return new(new ConnectedStream(client));
        }

        private async Task ServeAsync(IRpcTransport transport)
        {
            try
            {
                await serve(transport);
            }
            catch (Exception)
            {
                // The client sees it.
            }
        }
    }

    /// <summary>
    /// The policy of a gateway that lets a client ask for its own certificates, of some templates only.
    /// </summary>
    private sealed class OwnCertificates(params string[] templates) : RpcFilter
    {
        public override bool WantsStub(RequestInfo request) => true;

        public override Verdict OnRequest(RequestInfo request, ReadOnlyMemory<byte>? stub)
        {
            var operation = CertificateServices.ServerRequest;
            if (request.Interface != operation.Interface || request.Opnum != operation.Opnum
                || request.Syntax is not { } syntax || stub is not { } bytes)
            {
                return Verdict.Deny;
            }

            CertificateCall call;
            try
            {
                call = operation.Request.Decode(syntax, bytes);
            }
            catch (WireFormatException)
            {
                return Verdict.Deny;
            }

            // Without a request, the client asks what became of one.
            return call.Request is null || IsOwn(RequestSummary.Read(call.Request, call.Attributes))
                ? Verdict.Allow
                : Verdict.Deny;
        }

        private bool IsOwn(RequestSummary? summary) =>
            summary is { Format: RequestFormat.Pkcs10, Templates.Count: > 0 }
            && summary.Templates.All(asked => templates.Contains(asked, StringComparer.OrdinalIgnoreCase))
            && !summary.Attributes.Contains("SAN", StringComparer.OrdinalIgnoreCase);
    }
}
