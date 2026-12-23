using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Connector;

public class ConfigTests
{
    [Fact]
    public void SqlServerLogin()
    {
        var config = SqlConfig.FromConnectionString(
            "Server=tcp:db.example.com,1500;Initial Catalog=app;User ID=sa;Password=\"p;w=d\";Encrypt=Strict;"
            + "TrustServerCertificate=yes;Application Name=test");
        Assert.Equal("db.example.com", config.Host);
        Assert.Equal(1500, config.Port);
        Assert.Equal("app", config.Database);
        Assert.Equal(EncryptionMode.Strict, config.Encryption);
        Assert.True(config.TrustServerCertificate);
        Assert.Equal("test", config.ApplicationName);
        Assert.Equal(new SqlCredentials.Login("sa", "p;w=d"), config.Credentials);
        Assert.DoesNotContain("p;w=d", config.ToString());
        Assert.DoesNotContain("p;w=d", config.Credentials.ToString());
    }

    /// <summary>The path of a KDC proxy may hold a token: logs only get its host.</summary>
    [Fact]
    public void HidesThePathOfTheKdcProxy()
    {
        var text = SqlConfig.FromConnectionString(
            "Server=db;Integrated Security=true;User Id=alice;Password=x;KDC Proxy=https://gw:7171/jet/KdcProxy/secret")
            .Credentials.ToString();
        Assert.Contains("https://gw:7171/...", text);
        Assert.DoesNotContain("secret", text);
    }

    [Fact]
    public void WindowsAuthentication()
    {
        var config = SqlConfig.FromConnectionString(
            "Data Source=.\\SQLEXPRESS;Integrated Security=SSPI;User Id=CONTOSO\\alice;Password=secret;Authentication=Ntlm");
        Assert.Equal("localhost", config.Host);
        Assert.Equal("SQLEXPRESS", config.Instance);
        Assert.Null(config.Port);
        var sspi = Sspi(config);
        Assert.Equal(SspiPackage.Ntlm, sspi.Package);
        Assert.Equal("CONTOSO\\alice", sspi.UserName);
        Assert.DoesNotContain("secret", config.Credentials.ToString());

        sspi = Sspi(SqlConfig.FromConnectionString(
            "Server=db;Authentication=Kerberos;User Id=alice@CONTOSO.COM;Password=x;"
            + "KDC Proxy=https://gw.contoso.com/KdcProxy;KDC Proxy Certificate=C:\\ca.pem;KDC Proxy Exclude System Roots=true"));
        Assert.Equal(SspiPackage.Kerberos, sspi.Package);
        Assert.Equal("https://gw.contoso.com/KdcProxy", sspi.KdcUrl);
        Assert.Equal("C:\\ca.pem", sspi.KdcProxyCertificate);
        Assert.True(sspi.KdcProxyExcludeSystemRoots);

        // Asked for, and nobody's name: the current user.
        sspi = Sspi(SqlConfig.FromConnectionString("Server=db;Trusted_Connection=yes;SSPI Library=system"));
        Assert.Equal("", sspi.UserName);
        Assert.True(sspi.UseCurrentUser);
        Assert.Equal(SecurityBackend.System, sspi.Backend);
        Assert.Throws<ArgumentException>(() => SqlConfig.FromConnectionString("SSPI Library=openssl"));
    }

    /// <summary>A form that was left blank does not log in as the account of the service.</summary>
    [Theory]
    [InlineData("Authentication=Kerberos")]
    [InlineData("Authentication=Ntlm;User ID=;Password=x")]
    [InlineData("Authentication=Windows;User ID='  ';Password=x")]
    [InlineData("Integrated Security=True;Password=x")]
    [InlineData("Integrated Security=True;User ID=;Password=x")]
    [InlineData("Integrated Security=True;Domain=EXAMPLE")]
    public void A_blank_user_is_not_the_current_one(string settings)
    {
        var error = Assert.Throws<ArgumentException>(() => SqlConfig.FromConnectionString($"Server=db;{settings}"));
        Assert.Contains("User ID", error.Message);
        Assert.False(Sspi(SqlConfig.FromConnectionString("Server=db;Integrated Security=True;User ID=bob")).UseCurrentUser);
    }

    [Theory]
    [InlineData("Encrypt=Strict", true)]
    [InlineData("Encrypt=Strict;Channel Binding=false", false)]
    [InlineData("Encrypt=true", false)]
    [InlineData("Encrypt=true;ChannelBinding=true", true)]
    [InlineData("", false)]
    public void ChannelBindingDefaultsToStrict(string extra, bool expected) => Assert.Equal(
        expected,
        Sspi(SqlConfig.FromConnectionString($"Server=db;User Id=EXAMPLE\\bob;Password=x;Authentication=Ntlm;{extra}"))
            .ChannelBinding);

    [Theory]
    [InlineData("db", "db", null, null, SqlTransport.Auto, null)]
    [InlineData("(local)", "localhost", null, null, SqlTransport.Auto, null)]
    [InlineData("tcp:db , 1500", "db", null, 1500, SqlTransport.Tcp, null)]
    [InlineData(@"db\SALES,1500", "db", "SALES", 1500, SqlTransport.Auto, null)]
    [InlineData(@"db\MSSQLSERVER", "db", null, null, SqlTransport.Auto, null)]
    [InlineData("::1", "::1", null, null, SqlTransport.Auto, null)]
    [InlineData("tcp:[fe80::1],1500", "fe80::1", null, 1500, SqlTransport.Tcp, null)]
    [InlineData(@"np:\\.\pipe\MSSQL$SALES\sql\query", "localhost", null, null, SqlTransport.NamedPipe, @"MSSQL$SALES\sql\query")]
    [InlineData(@"\\db\pipe\sql\query", "db", null, null, SqlTransport.NamedPipe, @"sql\query")]
    [InlineData(@"lpc:.\SQLEXPRESS", "localhost", "SQLEXPRESS", null, SqlTransport.NamedPipe, null)]
    public void Servers(string server, string host, string? instance, int? port, SqlTransport transport, string? pipe)
    {
        var config = SqlConfig.FromConnectionString($"Server={server}");
        Assert.Equal((host, instance, port, transport, pipe), (config.Host, config.Instance, config.Port, config.Transport, config.PipeName));
    }

    [Theory]
    [InlineData("Server=admin:db")]
    [InlineData("Server=db,70000")]
    [InlineData("Server=db,x")]
    [InlineData(@"Server=\\db\sql")]
    [InlineData("Encrypt=maybe")]
    [InlineData("Packet Size=100")]
    [InlineData("Min Pool Size=5;Max Pool Size=2")]
    [InlineData("Colour=blue")]
    [InlineData("AttachDbFilename=x.mdf")]
    [InlineData("Access Token=abc;Authentication=ActiveDirectoryDefault")]
    public void InvalidStrings(string text) =>
        Assert.Throws<ArgumentException>(() => SqlConfig.FromConnectionString(text));

    [Fact]
    public void SqlClientKeywords()
    {
        var config = SqlConfig.FromConnectionString(
            "Addr=db;UID=sa;PWD=x;MultipleActiveResultSets=true;Multiple Active Result Sets=true;Min Pool Size=1;"
            + "Max Pool Size=7;Pooling=false;Connection Lifetime=60;ConnectRetryCount=0;Connect Retry Interval=5;"
            + "Timeout=3;Command Timeout=0;Failover Partner=;ApplicationIntent=ReadOnly;Enlist=true;WSID=me;"
            + "Persist Security Info=true;Type System Version=Latest;MultiSubnetFailover=True;Packet Size=8000");
        Assert.True(config is { Mars: true, MinPoolSize: 1, MaxPoolSize: 7, Pooling: false, ConnectRetryCount: 0 });
        Assert.True(config is { FailoverPartner: null, WorkstationId: "me", PersistSecurityInfo: true, PacketSize: 8000 });
        Assert.True(config is { ApplicationIntent: ApplicationIntent.ReadOnly, MultiSubnetFailover: true });
        Assert.Equal(TimeSpan.FromSeconds(60), config.ConnectionLifetime);
        Assert.Equal(TimeSpan.FromSeconds(3), config.ConnectTimeout);
        Assert.Equal(TimeSpan.Zero, config.CommandTimeout);
    }

    [Fact]
    public void EmptyValuesAreDefaults()
    {
        var config = SqlConfig.FromConnectionString(
            "Server=db;User Id=sa;Password=x;HostNameInCertificate=;ServerCertificate= ;Encrypt=;Packet Size=;"
            + "Connect Timeout=\"\";Authentication=;TrustServerCertificate=;Application Name=;MultipleActiveResultSets=");
        Assert.Equal(new SqlConfig { Host = "db", Credentials = new SqlCredentials.Login("sa", "x") }, config);
        Assert.Equal("db", config.TlsServerName);

        // The last value wins, whichever name it is given under.
        config = SqlConfig.FromConnectionString(
            "Database=a;Initial Catalog=;TrustServerCertificate=true;Trust Server Certificate=");
        Assert.Null(config.Database);
        Assert.False(config.TrustServerCertificate);
        Assert.Equal("b", SqlConfig.FromConnectionString("Database=a;Initial Catalog=b").Database);

        // Not a pin that is silently not checked.
        Assert.Throws<ArgumentException>(() => SqlConfig.FromConnectionString("Server=db;Server Certificate SHA256="));
    }

    [Theory]
    [InlineData("Server=db;Password=\"hunter\"2;Encrypt=Strict")]
    [InlineData("Server=db;Password='hunter'2")]
    [InlineData("Password=a;hunter2;Server=db")]
    [InlineData("Server=db;Password=a;hunter2")]
    [InlineData("Server=db;Password=a;hunter2=b")]
    [InlineData("Server=db;Password=\"hunter2")]
    [InlineData("Encrypt=hunter2")]
    public void MalformedStringsAreRefusedWithoutQuotingThem(string text)
    {
        var error = Assert.Throws<ArgumentException>(() => SqlConfig.FromConnectionString(text));
        Assert.DoesNotContain("hunter", error.ToString());
    }

    [Fact]
    public void Quotes()
    {
        var config = SqlConfig.FromConnectionString("Password=\"a\"\"b\" ; Server=db;;");
        Assert.Equal("db", config.Host);
        Assert.Equal(new SqlCredentials.Login("", "a\"b"), config.Credentials);
    }

    [Theory]
    [InlineData("ActiveDirectoryPassword", EntraMethod.Password, 1)]
    [InlineData("Active Directory Integrated", EntraMethod.Integrated, 2)]
    [InlineData("ActiveDirectoryInteractive", EntraMethod.Interactive, 3)]
    [InlineData("ActiveDirectoryServicePrincipal", EntraMethod.ServicePrincipal, 1)]
    [InlineData("ActiveDirectoryDeviceCodeFlow", EntraMethod.DeviceCodeFlow, 3)]
    [InlineData("ActiveDirectoryManagedIdentity", EntraMethod.ManagedIdentity, 3)]
    [InlineData("active directory msi", EntraMethod.ManagedIdentity, 3)]
    [InlineData("ActiveDirectoryDefault", EntraMethod.Default, 3)]
    [InlineData("ActiveDirectoryWorkloadIdentity", EntraMethod.WorkloadIdentity, 3)]
    public void EntraKeywords(string keyword, EntraMethod method, byte workflow)
    {
        Assert.Equal(method, EntraMethods.FromKeyword(keyword));
        Assert.Equal(workflow, method.Workflow());
        var config = SqlConfig.FromConnectionString($"Server=db;Authentication={keyword};User ID=me");
        Assert.Equal(new SqlCredentials.Entra(new EntraCredentials(method, "me")), config.Credentials);
    }

    [Fact]
    public void EntraTokensAreCached()
    {
        var credentials = new EntraCredentials(EntraMethod.ServicePrincipal, "app-id", "secret");
        var request = EntraTokenRequest.Create(
            credentials,
            new FedAuthInfoToken("https://login.microsoftonline.com/contoso.onmicrosoft.com/", "https://database.windows.net/"),
            new SqlConfig { Host = "db.database.windows.net" });
        Assert.Equal("https://database.windows.net/.default", request.Scope);
        Assert.Equal("contoso.onmicrosoft.com", request.Tenant);
        Assert.DoesNotContain("secret", request.ToString());
        Assert.DoesNotContain("secret", credentials.ToString());

        var cache = new EntraTokenCache();
        var now = DateTimeOffset.UnixEpoch.AddDays(100);
        Assert.Null(cache.Get(request, now));
        var token = new EntraToken("eyJ", now.AddHours(1));
        Assert.DoesNotContain("eyJ", token.ToString());
        cache.Add(request, token);
        Assert.Equal(token, cache.Get(request, now));
        Assert.Null(cache.Get(request, now.AddSeconds(3001)));

        // Another secret does not get the token the right one obtained.
        Assert.Null(cache.Get(With("app-id", "wrong"), now));
        Assert.Null(cache.Get(With("other", "secret"), now));
        Assert.Equal(token, cache.Get(With("app-id", "secret"), now));

        EntraTokenRequest With(string user, string password) => new()
        {
            Method = request.Method,
            Authority = request.Authority,
            Resource = request.Resource,
            Server = request.Server,
            UserId = user,
            Password = password,
        };
    }

    [Fact]
    public void Thumbprints()
    {
        var hash = Enumerable.Range(0, 32).Select(i => (byte)(i * 7)).ToArray();
        var hex = Convert.ToHexString(hash);
        Assert.Equal(hash, Certificates.ParseSha256(hex));
        Assert.Equal(hash, Certificates.ParseSha256(BitConverter.ToString(hash).Replace('-', ':').ToLowerInvariant()));
        Assert.Null(Certificates.ParseSha256(hex[2..]));
        Assert.Null(Certificates.ParseSha256(hex.Replace('0', 'g')));
    }

    [Fact]
    public void ChannelBindingFollowsTheSignature()
    {
        using var rsa = RSA.Create(2048);
        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        foreach (var hash in new[] { HashAlgorithmName.SHA256, HashAlgorithmName.SHA384, HashAlgorithmName.SHA512 })
        {
            Check(new CertificateRequest("CN=db", rsa, hash, RSASignaturePadding.Pkcs1), hash);
            Check(new CertificateRequest("CN=db", rsa, hash, RSASignaturePadding.Pss), hash);
            Check(new CertificateRequest("CN=db", ec, hash), hash);
        }

        Assert.Equal(SHA256.HashData([1, 2, 3]), Certificates.TlsServerEndPoint([1, 2, 3]));

        static void Check(CertificateRequest request, HashAlgorithmName hash)
        {
            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
            var binding = Certificates.ChannelBinding(certificate.RawData);
            Assert.Equal([.. "tls-server-end-point:"u8, .. CryptographicOperations.HashData(hash, certificate.RawData)], binding);
        }
    }

    private static SspiCredentials Sspi(SqlConfig config) =>
        Assert.IsType<SqlCredentials.Integrated>(config.Credentials).Options;
}
