using System.Buffers.Binary;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.TerminalServices;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

public class TerminalServicesTests
{
    private static readonly DateTime Time = new(2026, 9, 25, 12, 34, 56, DateTimeKind.Utc);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Sessions(NdrSyntax syntax)
    {
        Session[] sessions =
        [
            new() { Name = "Services", State = SessionState.Disconnected },
            new() { Id = 2, Name = "RDP-Tcp#0", State = SessionState.Active },
        ];
        var stub = LocalSessionManager.GetEnumResult.Response.Encode(syntax, (sessions, 2, 0));
        if (syntax == NdrSyntax.Ndr20)
        {
            // Referent, count, then for each: level, discriminant, ID, state, 33 characters and 2 bytes of padding.
            Assert.Equal(4 + 4 + (2 * (16 + 66 + 2)) + 8, stub.Length);
            Assert.Equal([1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, (byte)'S', 0], stub[8..26]);
        }

        var response = LocalSessionManager.GetEnumResult.Response.Decode(syntax, stub);
        Assert.Equal(sessions, response.Sessions);
        Assert.Equal((2u, 0u), (response.Count, response.Status));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void SessionInformations(NdrSyntax syntax)
    {
        var information = new SessionInformation
        {
            UserName = "alice",
            Domain = "CONTOSO",
            TerminalName = "RDP-Tcp#0",
            LogonTime = Time,
            IsDesktopLocked = true,
        };
        var parameters = LocalSessionManager.GetSessionInformation.Response;
        Assert.Equal((information, 0u), parameters.Decode(syntax, parameters.Encode(syntax, (information, 0))));
    }

    [Fact]
    public void SessionRequests()
    {
        Assert.Equal([255, 255, 255, 255], LocalSessionManager.OpenSession.Request.Encode(NdrSyntax.Ndr20, -1));
        Assert.Empty(LocalSessionManager.OpenEnum.Request.Encode(NdrSyntax.Ndr20, default));
        Assert.Equal(
            ((int)SessionState.Disconnected, 0u),
            LocalSessionManager.GetState.Response.Decode(NdrSyntax.Ndr20, new byte[] { 4, 0, 0, 0, 0, 0, 0, 0 }));

        // The handle, two strings with their three counts, the style, the timeout and bDoNotWait.
        var stub = LocalSessionManager.ShowMessageBox.Request.Encode(
            NdrSyntax.Ndr20, (new ContextHandle(0, Guid.Empty), "Hi", "Yes", 0x40, 5, true));
        Assert.Equal(20 + (12 + 6 + 2) + (12 + 8) + 12, stub.Length);
        Assert.Equal([3, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, (byte)'H', 0, (byte)'i', 0, 0, 0], stub[20..38]);
        Assert.Equal([0x40, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0, 0], stub[60..]);
    }

    /// <summary>The offsets are those of the C structure of MS-TSTS 6.5.</summary>
    [Fact]
    public void SessionClients()
    {
        var buffer = new byte[4000];
        Put(4, "LAPTOP");
        Put(46, "CONTOSO");
        Put(82, "alice");
        Put(124, "not to be read");
        Put(154, @"C:\work");
        Put(668, "app.exe");
        Put(1196, "192.0.2.7");
        BinaryPrimitives.WriteUInt64LittleEndian(buffer.AsSpan(1258), 0x0002_0020_0438_0780);
        var expected = new SessionClient
        {
            ComputerName = "LAPTOP",
            Domain = "CONTOSO",
            UserName = "alice",
            WorkingDirectory = @"C:\work",
            InitialProgram = "app.exe",
            Address = "192.0.2.7",
            HorizontalResolution = 1920,
            VerticalResolution = 1080,
            ColorDepth = 32,
            ProtocolType = 2,
        };
        Assert.Equal(expected, SessionClient.Decode(buffer));
        Assert.Throws<WireFormatException>(() => SessionClient.Decode(buffer.AsSpan(0, 1200)));

        void Put(int offset, string text) => Encoding.Unicode.GetBytes(text).CopyTo(buffer, offset);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void RemoteAddresses(NdrSyntax syntax)
    {
        var parameters = RemoteConnectionManager.GetRemoteAddress.Response;
        foreach (var address in new[] { "192.0.2.7:50000", "[2001:db8::7]:50000" })
        {
            var endPoint = IPEndPoint.Parse(address);
            Assert.Equal((endPoint, 0u), parameters.Decode(syntax, parameters.Encode(syntax, (endPoint, 0))));
        }

        if (syntax == NdrSyntax.Ndr20)
        {
            // The family, padding, the port in network order, padding, the address, sin_zero and the status.
            Assert.Equal(
                [2, 0, 0, 0, 0xC3, 0x50, 0, 0, 192, 0, 2, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                parameters.Encode(syntax, (IPEndPoint.Parse("192.0.2.7:50000"), 0)));
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Processes(NdrSyntax syntax)
    {
        ServerProcess[] processes =
        [
            new() { Information = new ProcessInformation() },
            new()
            {
                Information = new ProcessInformation
                {
                    ImageName = "notepad.exe\0",
                    ProcessId = 1234,
                    ParentProcessId = 5,
                    SessionId = 2,
                    StartTime = Time,
                    UserTime = TimeSpan.FromSeconds(3),
                    ThreadCount = 7,
                    WorkingSetSize = 1 << 20,
                    VirtualSize = 1 << 30,
                    PrivatePageCount = 9,
                },
                UserSid = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0],
            },
        ];
        var parameters = WinStation.GetAllProcesses.Response;
        var response = parameters.Decode(syntax, parameters.Encode(syntax, (0, 2, processes, true)));
        Assert.True(response.IsOk);
        Assert.Equal(2, response.Processes!.Length);
        Assert.Null(response.Processes[0].UserSid);
        Assert.Null(response.Processes[0].Information!.ImageName);
        Assert.Equal(processes[1].UserSid, response.Processes[1].UserSid!);

        // Records compare arrays by reference.
        var quotas = new ulong[4];
        Assert.Equal(
            processes[1].Information! with { ImageName = "notepad.exe", PoolQuotas = quotas },
            response.Processes[1].Information! with { PoolQuotas = quotas });
    }
}
