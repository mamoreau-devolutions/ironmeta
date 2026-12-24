using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Xunit;
using static Devolutions.IronLdap.Tests.Server.TestServer;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>Logging in as a group managed service account, whose password the test server gives.</summary>
public class ManagedAccountTests
{
    private const string Account = $"CN=app,{Users}";

    /// <summary>Like real ones, these are not valid text.</summary>
    private const string First = "\uDC00A\uD800\uD83D\uDE00\u0001\uD801";
    private const string Second = "\uDC00A\uD800\uD83D\uDE00\u0001\uD802";
    private const string Third = "\uDC00A\uD800\uD83D\uDE00\u0001\uD803";

    private static readonly TimeSpan Day = TimeSpan.FromDays(1);

    [Fact]
    public async Task LoginsThroughChanges()
    {
        await using var server = Start(null, Directory(Blob(First, null, Day, Day)));
        var clock = new Clock();
        var reads = 0;
        using var account = new ManagedAccount(Account, "app$", "EXAMPLE.COM", ConnectAsync, clock);
        var inUse = First;
        var tried = new List<string>();

        Assert.Equal([First], await LogOnAsync());
        Assert.Equal([First], await LogOnAsync());
        Assert.Equal(1, reads);

        // It changed earlier than announced: the refusal has it read again.
        server.Server.Access(directory => directory.Put(Account, Password(Blob(Second, First, Day, Day))));
        inUse = Second;
        Assert.Equal([First, Second], await LogOnAsync());
        Assert.Equal(2, reads);

        // The server of the login does not have the new one yet: the one before still works.
        inUse = First;
        Assert.Equal([Second, First], await LogOnAsync());
        Assert.Equal(2, reads);

        // Neither does: each is tried once, and the login's own exception comes out.
        inUse = Third;
        await Assert.ThrowsAsync<UnauthorizedAccessException>(LogOnAsync);
        Assert.Equal([Second, First], tried);
        Assert.Equal(3, reads);

        // An exception that is not about the password ends the login.
        tried.Clear();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(
            () => account.LogOnAsync(TryAsync, _ => false));
        Assert.Equal([Second], tried);

        // The time to read it again has come, in the last minutes of a password: the next one is there, and not in use.
        server.Server.Access(directory => directory.Put(
            Account, Password(Blob(Third, Second, TimeSpan.FromMinutes(3), Day))));
        clock.Now += Day;
        inUse = Second;
        Assert.Equal([Second], await LogOnAsync());
        Assert.Equal(4, reads);
        inUse = Third;
        Assert.Equal([Second, Third], await LogOnAsync());
        Assert.Equal(4, reads);

        // Logins that start together read the password once.
        clock.Now += Day;
        await Task.WhenAll(account.GetCredentialAsync(), account.GetCredentialAsync());
        Assert.Equal(5, reads);

        account.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => account.GetCredentialAsync());

        Task<LdapClient> ConnectAsync(CancellationToken token)
        {
            reads++;
            return LdapClient.ConnectAsync(server.Options(Ntlm()), token);
        }

        async Task<string> TryAsync(NetworkCredential credential, CancellationToken token)
        {
            await Task.Yield();
            Assert.Equal(("app$", "EXAMPLE.COM"), (credential.UserName, credential.Domain));
            tried.Add(credential.Password);
            return credential.Password == inUse ? inUse : throw new UnauthorizedAccessException();
        }

        async Task<List<string>> LogOnAsync()
        {
            tried.Clear();
            Assert.Equal(inUse, await account.LogOnAsync(TryAsync, e => e is UnauthorizedAccessException));
            return [.. tried];
        }
    }

    [Fact]
    public async Task ARefusalWithoutANewPassword()
    {
        await using var server = Start(null, Directory(Blob(First, null, Day, Day)));
        var connections = 0;
        using var account = new ManagedAccount(Account, "app$", "EXAMPLE.COM", token => connections++ == 0
            ? LdapClient.ConnectAsync(server.Options(Ntlm()), token)
            : throw new IOException("no connection"));
        await account.GetCredentialAsync();
        await Assert.ThrowsAsync<UnauthorizedAccessException>(() => account.LogOnAsync<int>(
            (_, _) => throw new UnauthorizedAccessException(), e => e is UnauthorizedAccessException));
        Assert.Equal(2, connections);
    }

    [Fact]
    public async Task UnreadablePasswords()
    {
        await using var server = Start(null, Directory(Blob(First, null, Day, Day)));
        await using (var clear = await server.ConnectAsync(Simple))
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => clear.ReadManagedPasswordAsync(Account));
        }

        await using var client = await server.ConnectAsync(Ntlm());
        var password = await client.ReadManagedPasswordAsync(Account);
        Assert.Equal(MemoryMarshal.AsBytes(First.AsSpan()).ToArray(), password!.Current);
        Assert.Null(await client.ReadManagedPasswordAsync(Admin));
        await Assert.ThrowsAnyAsync<LdapResultException>(() => client.ReadManagedPasswordAsync($"CN=none,{Users}"));

        using var account = new ManagedAccount(
            Admin, "admin", "", token => LdapClient.ConnectAsync(server.Options(Ntlm()), token));
        await Assert.ThrowsAsync<LdapProtocolException>(() => account.GetCredentialAsync());
    }

    private static LdapDirectory Directory(byte[] blob) => TestServer.Directory().Put(Account, Password(blob));

    private static PartialAttribute Password(byte[] blob) => new(ManagedPassword.AttributeName, [blob]);

    /// <summary><c>MSDS-MANAGEDPASSWORD_BLOB</c> (MS-ADTS 2.2.19).</summary>
    private static byte[] Blob(string current, string? previous, TimeSpan query, TimeSpan unchanged)
    {
        var blob = new List<byte>(new byte[16]);
        var header = new byte[16];
        header[0] = 1;
        Put(8, MemoryMarshal.AsBytes((current + '\0').AsSpan()));
        if (previous is not null)
        {
            Put(10, MemoryMarshal.AsBytes((previous + '\0').AsSpan()));
        }

        Put(12, BitConverter.GetBytes(query.Ticks));
        Put(14, BitConverter.GetBytes(unchanged.Ticks));
        BinaryPrimitives.WriteInt32LittleEndian(header.AsSpan(4), blob.Count);
        return [.. header, .. blob.Skip(16)];

        void Put(int offset, ReadOnlySpan<byte> value)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(header.AsSpan(offset), (ushort)blob.Count);
            blob.AddRange(value.ToArray());
        }
    }

    private sealed class Clock : TimeProvider
    {
        public TimeSpan Now { get; set; } = TimeSpan.FromDays(1000);

        public override long TimestampFrequency => TimeSpan.TicksPerSecond;

        public override long GetTimestamp() => Now.Ticks;
    }
}
