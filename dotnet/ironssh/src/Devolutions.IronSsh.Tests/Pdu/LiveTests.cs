using System.Net.Sockets;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Pdu;

/// <summary>
/// The version exchange and the <c>KEXINIT</c> of a real server. It needs no credentials: it disconnects before the key
/// exchange.
/// </summary>
public class LiveTests
{
    [SkippableFact]
    public async Task VersionExchangeAndKexInit()
    {
        var (host, port) = Live.Server();
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        using var client = new TcpClient();
        await client.ConnectAsync(host, port, timeout.Token);
        var stream = client.GetStream();
        await stream.WriteAsync(new Identification("IronSSH_test").ToArray(), timeout.Token);

        var received = new List<byte>();
        Identification? identification = null;
        while (identification is null)
        {
            if (Identification.TryReadLine(received.ToArray(), out identification, out var consumed))
            {
                if (identification is not null)
                {
                    // The parsed fields give back the line, which is hashed as V_S.
                    var line = System.Text.Encoding.ASCII.GetString(received.ToArray(), 0, consumed);
                    Assert.Equal(line.TrimEnd('\r', '\n'), identification.ToLine());
                }

                received.RemoveRange(0, consumed);
            }
            else
            {
                await ReceiveAsync();
            }
        }

        Assert.True(identification.IsSsh2);
        byte[]? payload;
        while (!TryReadPayload(out payload))
        {
            await ReceiveAsync();
        }

        var kexInit = Assert.IsType<KexInit>(Message.Decode(payload));
        Assert.NotEmpty(kexInit.KexAlgorithms);
        Assert.NotEmpty(kexInit.ServerHostKeyAlgorithms);
        Assert.NotEmpty(kexInit.EncryptionServerToClient);
        Assert.Contains("none", kexInit.CompressionServerToClient);
        Assert.Equal(payload, kexInit.ToArray());

        bool TryReadPayload(out byte[]? payload)
        {
            var found = Framing.Initial.TryRead(received.ToArray(), out var packet);
            payload = found ? packet.Payload.ToArray() : null;
            return found;
        }

        async Task ReceiveAsync()
        {
            var buffer = new byte[4096];
            var count = await stream.ReadAsync(buffer, timeout.Token);
            Assert.NotEqual(0, count);
            received.AddRange(buffer[..count]);
        }
    }
}
