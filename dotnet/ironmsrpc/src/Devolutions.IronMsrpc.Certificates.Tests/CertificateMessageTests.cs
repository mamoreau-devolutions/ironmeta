using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Certificates.Server;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Certificates.Tests;

/// <summary>The bytes are those of the Rust tests, worked out from the IDL of MS-ICPR 6 and MS-WCCE 6.</summary>
public class CertificateMessageTests
{
    [Fact]
    public void Requests()
    {
        var parameters = CertificateServices.ServerRequest.Request;
        byte[] ndr20 =
        [
            0, 1, 0, 0,

            // The name: a referent, the counts, the text.
            0, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, (byte)'C', 0, (byte)'A', 0, 0, 0, 0, 0,
            0, 0, 0, 0,

            // The attributes: a size, a referent, the count, the text with its terminator.
            8, 0, 0, 0, 4, 0, 2, 0, 8, 0, 0, 0, (byte)'a', 0, (byte)':', 0, (byte)'b', 0, 0, 0,
            2, 0, 0, 0, 8, 0, 2, 0, 2, 0, 0, 0, 0x30, 0,
        ];
        var call = new CertificateCall { Flags = 0x100, Authority = "CA", Attributes = "a:b", Request = [0x30, 0] };
        Assert.Equal(ndr20, parameters.Encode(NdrSyntax.Ndr20, call));
        foreach (var syntax in Enum.GetValues<NdrSyntax>())
        {
            var stub = parameters.Encode(syntax, call);
            var read = parameters.Decode(syntax, stub);
            Assert.Equal((0x100u, "CA", 0u, "a:b"), (read.Flags, read.Authority, read.RequestId, read.Attributes));
            Assert.Equal([0x30, 0], read.Request!);
            CheckHostile(parameters, syntax, stub);
        }

        // Attributes that end before their size does, and a size that is not that of the buffer.
        foreach (var (at, value) in new (int, byte)[] { (44, 0), (32, 7) })
        {
            var stub = (byte[])ndr20.Clone();
            stub[at] = value;
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(NdrSyntax.Ndr20, stub));
        }

        // The state of a request: no attributes and no request.
        Assert.Equal(
            [0, 0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, .. new byte[16]],
            parameters.Encode(NdrSyntax.Ndr20, new CertificateCall { RequestId = 7 }));

        // The text of a call has neither the attributes nor the request.
        Assert.DoesNotContain("a:b", call.ToString());
    }

    [Fact]
    public void Answers()
    {
        var parameters = CertificateServices.ServerRequest.Response;
        byte[] ndr64 =
        [
            9, 0, 0, 0, 5, 0, 0, 0,
            .. new byte[16],
            3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 0, 0, 0, 0, 0,
            4, 0, 0, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, (byte)'x', 0, 0, 0,
            0, 0, 0, 0,
        ];
        var read = parameters.Decode(NdrSyntax.Ndr64, ndr64);
        Assert.Equal((9u, 5u, "x", 0u), (read.RequestId, read.Disposition, read.Message, read.Status));
        Assert.Null(read.Chain);
        Assert.Equal([1, 2, 3], read.Certificate!);
        Assert.Equal(ndr64.Length, parameters.Encode(NdrSyntax.Ndr64, read).Length);
        CheckHostile(parameters, NdrSyntax.Ndr64, ndr64);
        CheckHostile(parameters, NdrSyntax.Ndr20, parameters.Encode(NdrSyntax.Ndr20, read));
    }

    [Fact]
    public void BuildsRequests()
    {
        var subject = new X500DistinguishedName("CN=web01");
        using var rsa = RSA.Create(2048);
        using var p256 = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var p384 = ECDsa.Create(ECCurve.NamedCurves.nistP384);
        using var p521 = ECDsa.Create(ECCurve.NamedCurves.nistP521);
        foreach (var request in new[]
            { Create().Sign(rsa), Create().Sign(p256), Create().Sign(p384), Create().Sign(p521) })
        {
            // This checks the signature.
            var read = CertificateRequest.LoadSigningRequest(
                request.ToArray(),
                HashAlgorithmName.SHA256,
                CertificateRequestLoadOptions.UnsafeLoadCertificateExtensions,
                RSASignaturePadding.Pkcs1);
            Assert.Equal(subject.RawData, read.SubjectName.RawData);
            var names = Assert.IsType<X509SubjectAlternativeNameExtension>(Assert.Single(read.CertificateExtensions));
            Assert.Equal(["web01.example.com"], names.EnumerateDnsNames());
            Assert.Equal([IPAddress.Parse("192.0.2.1")], names.EnumerateIPAddresses());
            Assert.Equal("CertificateTemplate:WebServer\nrmd:web01.example.com", request.Attributes);

            var summary = RequestSummary.Read(request.ToArray(), request.Attributes)!;
            Assert.Equal(["WebServer"], summary.Templates);
            Assert.Equal((RequestFormat.Pkcs10, null), (summary.Format, summary.OnBehalfOf));
            Assert.Equal(["CertificateTemplate", "rmd"], summary.Attributes);
        }

        EnrollmentRequestBuilder Create() => new EnrollmentRequestBuilder("WebServer")
            .SetSubject(subject)
            .AddDnsName("web01.example.com")
            .AddIpAddress(IPAddress.Parse("192.0.2.1"))
            .AddUserPrincipalName("web@example.com")
            .AddAttribute("rmd", "web01.example.com");
    }

    /// <summary>A value must not become another attribute.</summary>
    [Fact]
    public void RefusesWhatACaWouldReadOtherwise()
    {
        foreach (var template in new[] { "", " ", "User\nSAN:upn=admin@example.com", "User\0", "User\r", " User" })
        {
            Assert.ThrowsAny<ArgumentException>(() => new EnrollmentRequestBuilder(template));
        }

        foreach (var (name, value) in new[]
        {
            ("a:b", "c"),
            ("a b", "c"),
            ("", "c"),
            ("certificatetemplate", "Other"),

            // The CA removes these signs from a name.
            ("Certificate-Template", "Other"),
            ("requestername", @"EXAMPLE\alice"),
        })
        {
            Assert.ThrowsAny<ArgumentException>(() => new EnrollmentRequestBuilder("User").AddAttribute(name, value));
        }

        Assert.ThrowsAny<ArgumentException>(
            () => new EnrollmentRequestBuilder("User").AddExtension(new X509Extension("2.5.29.17", [], false)));
        Assert.ThrowsAny<ArgumentException>(() => EnrollmentRequest.FromPkcs10([0x30, 0]));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var secret = new EnrollmentRequestBuilder("User").AddAttribute("challenge", "Passw0rd!");
        Assert.DoesNotContain("Passw0rd!", secret.ToString());
        Assert.DoesNotContain("Passw0rd!", secret.Sign(key).ToString());
    }

    [Fact]
    public void SummariesSeeEveryTemplate()
    {
        // The extensions with a name, as a BMPString, and with an identifier.
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new EnrollmentRequestBuilder("User")
            .AddExtension(new("1.3.6.1.4.1.311.20.2", (byte[])[0x1E, 6, 0, (byte)'S', 0, (byte)'u', 0, (byte)'b'], false))
            .AddExtension(new("1.3.6.1.4.1.311.21.7", (byte[])[0x30, 7, 6, 2, 0x2A, 3, 2, 1, 5], false))
            .Sign(key)
            .ToArray();
        var summary = RequestSummary.Read(request, "Certificate-Template : Other \nnothing\nsan:dns=x")!;
        Assert.Equal(["Other", "Sub", "1.2.3"], summary.Templates);
        Assert.Equal(["CertificateTemplate", "san"], summary.Attributes);

        // Cut short or changed, it is something else or malformed.
        for (var i = 0; i < request.Length; i++)
        {
            Assert.Null(RequestSummary.Read(request.AsMemory(0, i), ""));
            foreach (var value in (byte[])[0, 0x30, 0x7F, 0x80, 0x84, 0xFF])
            {
                var changed = (byte[])request.Clone();
                changed[i] = value;
                RequestSummary.Read(changed, "");
            }
        }
    }

    [Fact]
    public void HostileAnswers()
    {
        using var ca = new TestCertificateAuthority("Example CA");
        var certificate = ca.GetCertificate();
        foreach (var (issued, chain) in new (byte[], byte[]?)[]
            { ([], null), ([0x30, 0], null), (certificate, [0x30, 0]) })
        {
            Assert.ThrowsAny<WireFormatException>(() => Read(new()
            {
                RequestId = 1,
                Disposition = CertificateDisposition.Issued,
                Certificate = issued,
                Chain = chain,
            }));
        }

        // No answer at all, and a pending request that could not be asked for.
        Assert.ThrowsAny<WireFormatException>(() => Read(new() { RequestId = 1 }));
        Assert.ThrowsAny<WireFormatException>(
            () => Read(new() { Disposition = CertificateDisposition.UnderSubmission }));

        // The reason comes as the disposition or as the result.
        const uint template = CertificateStatus.UnsupportedCertType;
        Assert.Equal(template, Denied(new() { RequestId = 1, Disposition = template }));
        Assert.Equal(template, Denied(new() { RequestId = 1, Status = template }));
        Assert.Null(Denied(new() { RequestId = 1, Disposition = CertificateDisposition.Denied }));
        CertificateAnswer[] unknown =
        [
            new() { Status = CertificateStatus.PropertyEmpty },
            new() { Disposition = CertificateStatus.PropertyEmpty },
        ];
        foreach (var missing in unknown)
        {
            var error = Assert.Throws<RpcException>(() => Read(missing, asksAgain: true));
            Assert.Equal(CertificateStatus.PropertyEmpty, error.Status);
        }

        Assert.Equal("CERTSRV_E_UNSUPPORTED_CERT_TYPE", CertificateStatus.Name(template));

        static EnrollmentOutcome Read(CertificateAnswer answer, bool asksAgain = false) =>
            EnrollmentOutcome.Read("test", answer, asksAgain);

        static uint? Denied(CertificateAnswer answer) => Assert.IsType<EnrollmentOutcome.Denied>(Read(answer)).Status;
    }

    [Fact]
    public void Properties()
    {
        byte[] table =
        [
            0x1D, 0, 0, 0, 4, 0, 0, 0, 24, 0, 0, 0,
            0x0C, 0, 0, 0, 3, 0, 1, 0, 28, 0, 0, 0,
            (byte)'T', 0, 0, 0, (byte)'C', 0, 0, 0,
        ];
        Assert.Equal(
            [new(0x1D, CaPropertyType.Text, false, "T"), new(0x0C, CaPropertyType.Binary, true, "C")],
            CaPropertyInfo.ReadAll(2, table));

        // More entries than there are, and a name outside.
        Assert.ThrowsAny<WireFormatException>(() => CaPropertyInfo.ReadAll(3, table));
        Assert.ThrowsAny<WireFormatException>(() => CaPropertyInfo.ReadAll(uint.MaxValue, table));
        table[8] = 0xFF;
        Assert.ThrowsAny<WireFormatException>(() => CaPropertyInfo.ReadAll(2, table));

        var info = ((int[])[40, 1, 2, 1, 0, 44, 1, 0, 0, 1]).SelectMany(BitConverter.GetBytes).ToArray();
        var read = CaInfo.Read(info);
        Assert.Equal((CaType.EnterpriseSubordinate, 2u, true), (read.CaType, read.SigningCertificates, read.IsEnterprise));
        Assert.True(read.RoleSeparation);
        Assert.ThrowsAny<WireFormatException>(() => CaInfo.Read(info.AsSpan(0, 20)));

        // A Windows CA sends CAINFO for the numbers in it, and a byte for a state.
        Assert.Equal(2, CaInfo.ReadNumber(CaProperty.SigningCertificateCount, info));
        Assert.Equal(3, CaInfo.ReadNumber(CaProperty.SigningCertificateCount, [3, 0, 0, 0]));
        Assert.Equal(3, CaInfo.ReadNumber(CaProperty.CrlState, [3]));
        Assert.ThrowsAny<WireFormatException>(() => CaInfo.ReadNumber(CaProperty.CrlState, info));
        Assert.ThrowsAny<WireFormatException>(() => CaInfo.ReadNumber(CaProperty.MaxPropertyId, info.AsSpan(0, 20)));

        Assert.Equal([new("User", "1.2.3"), new("Old", null)], IssuedTemplate.ReadAll("User\n1.2.3\nOld\n\n"));
    }

    [Fact]
    public void WhoMayEnroll()
    {
        var users = new RpcSid(5, 11);
        var administrators = new RpcSid(5, 9);
        var everyone = new RpcSid(1, 0);
        var enroll = new Guid("0e10c968-78fb-11d2-90d4-00c04f79dc55");

        // The last four: all extended rights, reading, an inherited entry for what is below, another right.
        var descriptor = Descriptor(
            (6, 0, 0x100, enroll, everyone),
            (5, 0, 0x100, enroll, users),
            (0, 0, 0x000F_01FF, null, administrators),
            (0, 0, 0x0002_0094, null, everyone),
            (0, 8, 0x100, null, everyone),
            (5, 0, 0x100, Guid.NewGuid(), everyone));
        var permissions = EnrollmentPermissions.FromSecurityDescriptor(descriptor)!;
        Assert.Equal(3, permissions.Entries!.Count);
        Assert.True(permissions.MayEnroll([users]));
        Assert.False(permissions.MayAutoEnroll([users]));
        Assert.True(permissions.MayAutoEnroll([administrators]));

        // The refusal comes first.
        Assert.False(permissions.MayEnroll([users, everyone]));
        Assert.False(permissions.MayEnroll([]));
        for (var i = 0; i < descriptor.Length; i++)
        {
            Assert.Null(EnrollmentPermissions.FromSecurityDescriptor(descriptor.AsSpan(0, i)));
        }

        // Without a DACL everyone may; when the search left it out, nobody knows.
        descriptor[16] = 0;
        Assert.True(EnrollmentPermissions.FromSecurityDescriptor(descriptor)!.MayEnroll([]));
        descriptor[2] = 0;
        Assert.Null(EnrollmentPermissions.FromSecurityDescriptor(descriptor));
    }

    [Fact]
    public void DirectoryEntries()
    {
        var entry = new Dictionary<string, byte[][]>
        {
            ["cn"] = ["Smartcard"u8.ToArray()],
            ["flags"] = ["131616"u8.ToArray()],
            ["msPKI-Certificate-Name-Flag"] = ["-2113929215"u8.ToArray()],
            ["msPKI-Enrollment-Flag"] = ["2"u8.ToArray()],
            ["pKIExtendedKeyUsage"] = ["1.3.6.1.5.5.7.3.2"u8.ToArray(), "1.3.6.1.4.1.311.20.2.2"u8.ToArray()],

            // A year.
            ["pKIExpirationPeriod"] = [[0x00, 0x40, 0x39, 0x87, 0x2E, 0xE1, 0xFE, 0xFF]],
        };
        var template = CertificateTemplate.FromEntry(entry.GetValueOrDefault)!;
        Assert.Equal(("Smartcard", 1u, 0x8200_0001u), (template.Name, template.SchemaVersion, template.NameFlags));
        Assert.True(template is { SubjectInRequest: true, NeedsApproval: true, IsForComputers: false, Permissions: null });
        Assert.Equal(TimeSpan.FromDays(365), template.Validity);
        Assert.Equal(2, template.ExtendedKeyUsages.Count);

        entry = new()
        {
            ["cn"] = ["Example CA"u8.ToArray()],
            ["dNSHostName"] = ["ca.example.com"u8.ToArray()],
            ["certificateTemplates"] = ["User"u8.ToArray(), "Smartcard"u8.ToArray()],
        };
        var ca = EnterpriseCa.FromEntry(entry.GetValueOrDefault)!;
        Assert.Equal(("Example CA", "ca.example.com"), (ca.Name, ca.DnsHostName));
        Assert.Equal(["User", "Smartcard"], ca.Templates);
        Assert.Null(EnterpriseCa.FromEntry(_ => null));
        Assert.StartsWith("CN=Certificate Templates,CN=Public", EnrollmentDirectory.TemplatesOf("CN=Configuration,DC=example"));
    }

    private static byte[] Descriptor(params (byte Type, byte Flags, uint Mask, Guid? Object, RpcSid Sid)[] aces)
    {
        var entries = new List<byte>();
        foreach (var (type, flags, mask, right, sid) in aces)
        {
            var body = new List<byte>(BitConverter.GetBytes(mask));
            if (type >= 5)
            {
                body.AddRange(BitConverter.GetBytes(right is null ? 0 : 1));
                body.AddRange(right?.ToByteArray() ?? []);
            }

            body.AddRange([sid.Revision, sid.SubAuthorityCount, .. sid.IdentifierAuthority]);
            body.AddRange(sid.SubAuthority.SelectMany(BitConverter.GetBytes));
            entries.AddRange([type, flags, .. BitConverter.GetBytes((ushort)(body.Count + 4)), .. body]);
        }

        return
        [
            1, 0, 4, 0x80, .. new byte[12], 20, 0, 0, 0,
            4, 0, .. BitConverter.GetBytes((ushort)(entries.Count + 8)), (byte)aces.Length, 0, 0, 0,
            .. entries,
        ];
    }

    /// <summary>A stub cut short or with a wrong byte decodes to something, or fails as malformed.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }
}
