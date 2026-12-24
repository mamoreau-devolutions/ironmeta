using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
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
    /// Has the CA <b>issue two certificates</b> of the template <c>IRONMSRPC_TEST_CA_TEMPLATE</c>, such as <c>User</c>, over
    /// RPC and over DCOM, and revokes them. The account has to be allowed to do so.
    /// </summary>
    [SkippableFact]
    public async Task EnrollAndRevoke()
    {
        var template = Require("IRONMSRPC_TEST_CA_TEMPLATE");
        var (server, options) = Lab();
        await using var client = await CertificateAuthorityClient.ConnectAsync(server, options);
        await using var passage = await CertificatePassageClient.ConnectAsync(server, options);
        await using var administration = await CaAdministrationClient.ConnectAsync(server, options);
        foreach (var isDcom in new[] { false, true })
        {
            using var key = RSA.Create(2048);
            var request = new EnrollmentRequestBuilder(template).Sign(key);
            var outcome = isDcom
                ? await client.SubmitAsync(request)
                : await passage.SubmitAsync(client.Authority, request);
            var issued = Assert.IsType<EnrollmentOutcome.Issued>(outcome);
            output.WriteLine($"request {issued.RequestId} issued");
            EnrollmentOutcome again;
            using var certificate = X509CertificateLoader.LoadCertificate(issued.Certificate);
            try
            {
                again = await client.RetrieveAsync(issued.RequestId);
            }
            finally
            {
                await administration.RevokeAsync(certificate.SerialNumber, RevocationReason.CessationOfOperation);
                output.WriteLine($"request {issued.RequestId} revoked");
            }

            // Until the clock of the CA has passed the date of the revocation, the certificate is good.
            var state = await administration.GetCertificateStateAsync(certificate.SerialNumber);
            for (var i = 0; i < 50 && state.State == CaCertificateState.Valid; i++)
            {
                await Task.Delay(100);
                state = await administration.GetCertificateStateAsync(certificate.SerialNumber);
            }

            Assert.Equal((CaCertificateState.Revoked, RevocationReason.CessationOfOperation), state);
            Assert.NotEmpty(issued.Chain);
            Assert.Equal(issued.Certificate, Assert.IsType<EnrollmentOutcome.Issued>(again).Certificate);
        }
    }

    [SkippableFact]
    public async Task ReadTheDatabaseOfACa()
    {
        var (server, options) = Lab();
        await using var client = await CaAdministrationClient.ConnectAsync(server, options);
        await client.PingAsync();
        Assert.True(await client.MayReadAsync());
        output.WriteLine($"my rights: {await client.GetMyRightsAsync()}");
        Assert.NotEmpty((await client.GetPermissionsAsync()).Entries!);
        await client.GetOfficerRightsAsync();
        await client.GetAuditFilterAsync();
        Assert.NotEmpty(await client.GetTemplatesAsync());
        Assert.NotEmpty(await client.GetPropertyInfosAsync());
        Assert.Equal(0x30, (await client.GetCrlAsync())[0]);
        Assert.NotEmpty(await client.GetDefaultColumnsAsync(CaDefaultColumns.Issued));
        foreach (var table in Enum.GetValues<CaTable>())
        {
            Assert.NotEmpty((await client.GetColumnsAsync(table)).Columns);
        }

        var schema = await client.GetColumnsAsync(CaTable.Requests);
        string[] names =
        [
            CaColumnName.RequestId, CaColumnName.RawRequest, CaColumnName.Disposition, CaColumnName.DispositionMessage,
            CaColumnName.StatusCode, CaColumnName.SubmittedWhen, CaColumnName.ResolvedWhen, CaColumnName.RevokedWhen,
            CaColumnName.RevokedEffectiveWhen, CaColumnName.RevokedReason, CaColumnName.RequesterName,
            CaColumnName.CallerName, CaColumnName.RawCertificate, CaColumnName.CertificateTemplate,
            CaColumnName.SerialNumber, CaColumnName.NotBefore, CaColumnName.NotAfter, CaColumnName.CommonName,
            CaColumnName.DistinguishedName,
        ];
        var rows = new List<CaRow>();
        await using (var view = await client.OpenViewAsync(schema.Query(names)))
        {
            CaRowPage page;
            do
            {
                page = await view.ReadPageAsync(7);
                rows.AddRange(page.Rows);
            }
            while (page.Rows.Count == 7 && rows.Count < 140);
            output.WriteLine($"{rows.Count} rows, total {page.Total}");
        }

        Assert.NotEmpty(rows);
        Assert.All(rows, row => Assert.Equal(row.Id, row[0]));
        foreach (var row in rows.Take(3))
        {
            await client.GetAttributesAsync(row.Id);
            await client.GetExtensionsAsync(row.Id);
        }

        var query = schema.Issued(CaColumnName.SerialNumber)
            .Where(CaColumnName.RequestId, CaSeekOperator.Greater, 0u, CaSortOrder.Descending);
        await using (var view = await client.OpenViewAsync(query))
        {
            var latest = (await view.ReadPageAsync(5)).Rows;
            Assert.Equal(latest.OrderByDescending(row => row.Id), latest);
            Assert.Equal(
                (CaCertificateState.Valid, null), await client.GetCertificateStateAsync((string)latest[0][0]!));
        }

        var crls = await client.GetColumnsAsync(CaTable.Crls);
        await using var crlView = await client.OpenViewAsync(
            crls.Query([.. crls.Columns.Select(column => column.Name)]));
        await crlView.ReadPageAsync(3);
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
