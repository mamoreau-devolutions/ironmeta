using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.NamedPipes;
using Xunit.Abstractions;

namespace Devolutions.IronMsrpc.Certificates.Tests;

/// <summary>
/// A Windows CA, with the environment variables of the Rust tests: <c>IRONMSRPC_TEST_CA_SERVER</c>,
/// <c>IRONMSRPC_TEST_USER</c> (<c>DOMAIN\user</c>) and <c>IRONMSRPC_TEST_PASSWORD</c>.
/// </summary>
public class CertificateLiveTests(ITestOutputHelper output)
{
    [SkippableFact]
    public async Task ReadACa()
    {
        var (server, options) = Lab();
        await using var client = await CertificateAuthorityClient.ConnectAsync(server, options);
        await client.PingAsync();
        var info = await client.GetInfoAsync();
        Assert.Contains(
            await client.GetPropertyInfosAsync(), found => found.Id == CaProperty.Templates && found.DisplayName.Length > 0);
        Assert.Equal(info.IsEnterprise, (await client.GetTemplatesAsync()).Count > 0);
        Assert.NotNull(CertificateFields.Read(await client.GetCertificateAsync()));
        Assert.True(await client.GetNumberPropertyAsync(CaProperty.SigningCertificateCount) > 0);

        // The other interface, over TCP and over the named pipe.
        await using (var passage = await CertificatePassageClient.ConnectAsync(server, options))
        {
            await MissingAsync(passage, client.Authority);
        }

        await using var pipe = new CertificatePassageClient(await PipeConnection.ConnectAsync(
            server, CertificateServices.Pipe, CertificateServices.Passage, options));
        await MissingAsync(pipe, client.Authority);

        static async Task MissingAsync(CertificatePassageClient passage, string authority)
        {
            var error = await Assert.ThrowsAsync<RpcException>(() => passage.RetrieveAsync(authority, 0x7FFF_FFF0));
            Assert.True(error.Status is CertificateStatus.PropertyEmpty or CertificateStatus.NoRequest);
            await Assert.ThrowsAsync<RpcException>(() => passage.RetrieveAsync("no such authority", 1));
        }
    }

    /// <summary>
    /// Has the CA <b>issue two certificates</b> of the template <c>IRONMSRPC_TEST_CA_TEMPLATE</c>, such as <c>User</c>, and
    /// tells their numbers: revoke them afterwards.
    /// </summary>
    [SkippableFact]
    public async Task Enroll()
    {
        var template = Require("IRONMSRPC_TEST_CA_TEMPLATE");
        var (server, options) = Lab();
        await using var client = await CertificateAuthorityClient.ConnectAsync(server, options);
        await using var passage = await CertificatePassageClient.ConnectAsync(server, options);
        foreach (var isDcom in new[] { false, true })
        {
            using var key = RSA.Create(2048);
            var request = new EnrollmentRequestBuilder(template).Sign(key);
            var outcome = isDcom
                ? await client.SubmitAsync(request)
                : await passage.SubmitAsync(client.Authority, request);
            var issued = Assert.IsType<EnrollmentOutcome.Issued>(outcome);
            output.WriteLine($"request {issued.RequestId} issued: revoke it");
            Assert.NotEmpty(issued.Chain);
            var again = Assert.IsType<EnrollmentOutcome.Issued>(await client.RetrieveAsync(issued.RequestId));
            Assert.Equal(issued.Certificate, again.Certificate);
        }
    }

    private static (string Server, RpcConnectionOptions Options) Lab() => (
        Require("IRONMSRPC_TEST_CA_SERVER"),
        new RpcConnectionOptions
        {
            Credential = new NetworkCredential(Require("IRONMSRPC_TEST_USER"), Require("IRONMSRPC_TEST_PASSWORD")),
            Package = SecurityPackage.Ntlm,
        });

    private static string Require(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }
}
