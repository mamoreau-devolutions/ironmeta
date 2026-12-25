using Devolutions.IronMsrpc.Certificates.Server;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;

namespace Devolutions.IronMsrpc.Certificates.Tests;

/// <summary>The administration of the test CA.</summary>
public sealed partial class CertificateServerTests
{
    private const CaRights AllRights =
        CaRights.Administrator | CaRights.Officer | CaRights.Read | CaRights.Enroll;

    [Fact]
    public async Task Views()
    {
        var administration = await AdministerAsync("User", "Reviewed", "User", "Unknown", "User", "Reviewed");
        await using var client = await CaAdministrationClient.ConnectAsync(
            "server", DcomOptions(administration.CreateDcomServer(), null));
        Assert.Equal(Name, client.Authority);
        await client.PingAsync();
        Assert.True(await client.MayReadAsync());
        var schema = await client.GetColumnsAsync(CaTable.Requests);
        Assert.NotNull(schema.Find(CaColumnName.RawCertificate));
        Assert.Equal([0x1000u, 0x1002, 0x1008], await client.GetDefaultColumnsAsync(CaDefaultColumns.Waiting));

        // All of them, page by page, with a second view open next to it.
        string[] names = [CaColumnName.RequestId, CaColumnName.SerialNumber, CaColumnName.RequesterName];
        await using (var all = await client.OpenViewAsync(schema.Query(names)))
        {
            var page = await all.ReadPageAsync(4);
            Assert.Equal([1u, 2, 3, 4], Ids(page));
            Assert.Null(page.Total);
            Assert.Equal(1u, page.Rows[0][0]);
            Assert.NotNull(page.Rows[0][1]);
            Assert.Null(page.Rows[1][1]);
            Assert.Equal(AliceName, page.Rows[1][2]);
            Assert.Equal([2u, 6], Ids(await ReadAsync(client, schema.Waiting(names))));
            page = await all.ReadPageAsync(4);
            Assert.Equal([5u, 6], Ids(page));
            Assert.Equal(6u, page.Total);
            Assert.Empty((await all.ReadPageAsync(4)).Rows);
            all.Position = 2;
            Assert.Equal([3u], Ids(await all.ReadPageAsync(1)));
        }

        var sorted = await ReadAsync(client, schema.Issued(CaColumnName.RawCertificate)
            .Where(CaColumnName.RequestId, CaSeekOperator.Less, 5u, CaSortOrder.Descending));
        Assert.Equal([3u, 1], Ids(sorted));
        Assert.Equal(_ca.Records[2].Certificate, sorted.Rows[0][0]);
        var failed = await ReadAsync(client, schema.Failed(CaColumnName.StatusCode));
        Assert.Equal([4u], Ids(failed));
        Assert.Equal(CertificateStatus.UnsupportedCertType, failed.Rows[0][0]);

        Assert.Equal("User", Assert.Single(await client.GetAttributesAsync(1)).Value);
        Assert.Empty(await client.GetExtensionsAsync(1));
        await Assert.ThrowsAsync<ArgumentException>(() => client.OpenViewAsync(schema.Query()));
    }

    [Fact]
    public async Task DecisionsOfAnOfficer()
    {
        var administration = await AdministerAsync("Reviewed", "Reviewed", "User");
        await using var client = await ConnectAsync(administration);
        Assert.Equal(Resubmission.Issued, await client.ApproveAsync(1));
        await client.DenyAsync(2);
        await using (var requests = await CertificateAuthorityClient.ConnectAsync("server", DcomOptions(null)))
        {
            Issued(await requests.RetrieveAsync(1));
            Denied(await requests.RetrieveAsync(2));
        }

        await FailsAsync(CaAdministrationStatus.BadRequestStatus, client.ApproveAsync(3));
        await FailsAsync(CaAdministrationStatus.BadRequestStatus, client.DenyAsync(3));
        await FailsAsync(CertificateStatus.PropertyEmpty, client.ApproveAsync(9));

        // In capitals, with a zero in front: the CA wants neither.
        var serial = _ca.Records[2].SerialNumber!;
        var written = "0" + serial.ToUpperInvariant();
        var when = DateTimeOffset.UtcNow.AddMinutes(-1);
        Assert.Equal((CaCertificateState.Valid, null), await client.GetCertificateStateAsync(written));
        await client.RevokeAsync(written, RevocationReason.CertificateHold, when);
        Assert.Equal(
            (CaCertificateState.Revoked, RevocationReason.CertificateHold),
            await client.GetCertificateStateAsync(serial));
        await client.ReleaseFromHoldAsync(serial);
        Assert.Equal((CaCertificateState.Valid, null), await client.GetCertificateStateAsync(serial));
        await FailsAsync(CaAdministrationStatus.InvalidData, client.ReleaseFromHoldAsync(serial));
        await client.RevokeAsync(serial, RevocationReason.KeyCompromise, when);
        await FailsAsync(CaAdministrationStatus.InvalidData, client.ReleaseFromHoldAsync(serial));
        var schema = await client.GetColumnsAsync(CaTable.Requests);
        var revoked = Assert.Single((await ReadAsync(
            client, schema.Revoked(CaColumnName.RevokedReason, CaColumnName.RevokedEffectiveWhen))).Rows);
        Assert.Equal(((object)1u, (object)when), (revoked[0]!, revoked[1]!));

        Assert.Equal((CaCertificateState.NeverIssued, null), await client.GetCertificateStateAsync("1234"));
        await Assert.ThrowsAsync<ArgumentException>(() => client.GetCertificateStateAsync("xyz"));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.RevokeAsync(serial, (RevocationReason)7));
    }

    [Fact]
    public async Task SettingsOfTheCa()
    {
        var administration = await AdministerAsync();
        await using var client = await ConnectAsync(administration);
        var until = DateTimeOffset.FromUnixTimeSeconds(2_000_000_000);
        await client.PublishCrlsAsync(nextUpdate: until);
        await client.PublishCrlsAsync(CrlKinds.Base | CrlKinds.Republish);
        Assert.Equal(
            [new(CrlKinds.Base | CrlKinds.Delta, until), new(CrlKinds.Base | CrlKinds.Republish, null)],
            administration.Publications);
        administration.Crl = [0x30, 0];
        Assert.Equal([0x30, 0], await client.GetCrlAsync());

        var templates = await client.GetTemplatesAsync();
        Assert.Equal(3, templates.Count);
        IssuedTemplate[] kept = [.. templates.Where(template => template.Name != "Reviewed")];
        await client.SetTemplatesAsync(kept);
        Assert.Equal(kept, await client.GetTemplatesAsync());
        await Assert.ThrowsAsync<ArgumentException>(() => client.SetTemplatesAsync([]));
        await Assert.ThrowsAsync<ArgumentException>(() => client.SetTemplatesAsync([new("User\n1\nOther", null)]));
        await FailsAsync(CertificateStatus.InvalidArgument, client.SetTemplatesAsync([new("Unknown", null)]));
        Assert.NotEmpty(await client.GetPropertyInfosAsync());

        administration.Permissions = new([new(CaPermissionTests.Sid(544), true, AllRights)]);
        Assert.Equal(administration.Permissions.Entries, (await client.GetPermissionsAsync()).Entries);
        administration.Permissions = new((IReadOnlyList<CaAce>?)null);
        Assert.Null((await client.GetPermissionsAsync()).Entries);
        Assert.Equal(AllRights, await client.GetMyRightsAsync());
        Assert.Equal(new OfficerRights(null, null), await client.GetOfficerRightsAsync());
        Assert.Equal(0x7Fu, await client.GetAuditFilterAsync());
    }

    [Fact]
    public async Task SomeoneWhoOnlyReads()
    {
        var administration = (await AdministerAsync("Reviewed")).SetRights(AliceName, CaRights.Read);
        await using var client = await ConnectAsync(administration);
        await client.GetColumnsAsync(CaTable.Requests);
        await FailsAsync(CertificateStatus.AccessDenied, client.ApproveAsync(1));
        await FailsAsync(CertificateStatus.AccessDenied, client.PublishCrlsAsync());
        await using var other = await CaAdministrationClient.ConnectAsync(
            "server", DcomOptions(administration.CreateDcomServer(), null), "Other CA");
        await FailsAsync(CertificateStatus.InvalidArgument, other.PingAsync());
        await Assert.ThrowsAsync<ArgumentException>(
            () => CaAdministrationClient.ConnectAsync("server", new RpcConnectionOptions(), Name));
    }

    /// <summary>A CA that forgot the view: closing tells it, and disposing hides nothing with it.</summary>
    [Fact]
    public async Task ViewsThatDoNotClose()
    {
        var administration = await AdministerAsync("User");
        await using var dcom = new DcomClient("server", DcomOptions(administration.CreateDcomServer(), null));
        await using var client = await ConnectAsync(administration);
        var query = (await client.GetColumnsAsync(CaTable.Requests)).Query(CaColumnName.RequestId);

        await using (var view = await OpenForgottenAsync())
        {
            await FailsAsync(CaAdministrationStatus.InvalidHandle, view.CloseAsync());
            await view.CloseAsync();
        }

        await Assert.ThrowsAsync<InvalidOperationException>(async () =>
        {
            await using var view = await OpenForgottenAsync();
            throw new InvalidOperationException("the first failure");
        });

        // One that the CA has.
        var open = await client.OpenViewAsync(query);
        await open.ReadPageAsync(1);
        await open.CloseAsync();

        async Task<CaView> OpenForgottenAsync()
        {
            var target = await dcom.ActivateAsync(
                CaAdministrationServices.ClsidCertAdmin, CaAdministrationServices.IidCertAdmin2);
            var view = new CaView(target, Name, query);
            Assert.Single((await view.ReadPageAsync(1)).Rows);
            var status = await target.CallAsync(
                CertAdminOpnum.CloseView,
                encoder => encoder.WriteValue(NdrType.Unique(NdrType.WideString), Name),
                d => d.ReadValue(NdrType.U32));
            Assert.Equal(0u, status);
            return view;
        }
    }

    /// <summary>The policy of a gateway for someone who looks at a CA with the account of an administrator.</summary>
    [Fact]
    public async Task ProxyThatLetsAnAdministratorRead()
    {
        var administration = await AdministerAsync("Reviewed", "User");
        var policy = new RpcPolicy()
            .RequireAuthLevel(AuthLevel.PacketPrivacy)
            .AllowDcomRuntime()
            .AllowActivation(CaAdministrationServices.ClsidCertAdmin)
            .AllowOperations(
                new SyntaxId(CaAdministrationServices.IidCertAdmin2, 0), CaAdministrationServices.Reading);
        await using var client = await ConnectAsync(administration, policy);
        var schema = await client.GetColumnsAsync(CaTable.Requests);
        Assert.Equal([1u], Ids(await ReadAsync(client, schema.Waiting(CaColumnName.RequestId))));
        var serial = _ca.Records[1].SerialNumber!;
        foreach (var refused in new Func<Task>[]
        {
            () => client.ApproveAsync(1),
            () => client.DenyAsync(1),
            () => client.RevokeAsync(serial, RevocationReason.CertificateHold),
            () => client.PublishCrlsAsync(),
            () => client.SetTemplatesAsync([new("User", null)]),
        })
        {
            await FailsAsync(RpcStatus.ErrorAccessDenied, refused());
        }

        Assert.Equal((CaCertificateState.Valid, null), await client.GetCertificateStateAsync(serial));
        Assert.Empty(administration.Publications);
    }

    private static IEnumerable<uint> Ids(CaRowPage page) => page.Rows.Select(row => row.Id);

    private static async Task<CaRowPage> ReadAsync(CaAdministrationClient client, CaViewQuery query)
    {
        await using var view = await client.OpenViewAsync(query);
        return await view.ReadPageAsync(100);
    }

    private static Task<CaAdministrationClient> ConnectAsync(
        TestCaAdministration administration, RpcPolicy? policy = null)
    {
        // The client encrypts even so.
        var options = DcomOptions(administration.CreateDcomServer(), policy);
        options = options with { Bind = options.Bind with { AuthLevel = AuthLevel.Connect } };
        return CaAdministrationClient.ConnectAsync("server", options, Name);
    }

    /// <summary>The administration of the CA, for an account that may do everything, after these requests.</summary>
    private async Task<TestCaAdministration> AdministerAsync(params string[] templates)
    {
        await using var client = await CertificateAuthorityClient.ConnectAsync("server", DcomOptions(null));
        foreach (var template in templates)
        {
            await client.SubmitAsync(Request(template));
        }

        return new TestCaAdministration(_ca).SetRights(AliceName, AllRights);
    }
}
