using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Tests.Server;

/// <summary>Echoes stubs, names the client, fails on demand.</summary>
internal sealed class EchoService(SyntaxId syntax) : IRpcService
{
    public const ushort Echo = 0;
    public const ushort WhoAmI = 1;
    public const ushort Fail = 2;

    /// <summary>Answers with the transfer syntax and the authentication level.</summary>
    public const ushort Describe = 3;
    public const ushort Verified = 4;

    /// <summary>Echoes once <see cref="Open"/> lets it, by the number that starts the stub.</summary>
    public const ushort Gated = 5;

    /// <summary><c>void Scale([in] long factor, [in] pipe long values, [out] pipe long scaled, [out] long count)</c>.</summary>
    public const ushort Scale = 6;

    /// <summary>Answers with as many bytes as asked for.</summary>
    public const ushort Download = 7;

    /// <summary>Blocks its thread, instead of waiting.</summary>
    public const ushort Blocking = 8;
    public const ushort Broken = 9;

    /// <summary>Echoes its request, streamed.</summary>
    public const ushort EchoStream = 10;

    /// <summary>Sends its response until the client leaves.</summary>
    public const ushort Endless = 11;

    public const ushort EchoAgain = 12;

    /// <summary>Never answers: it waits until it is canceled.</summary>
    public const ushort Waiting = 13;

    public const uint Failure = 0x1234;

    public static readonly SyntaxId First = new("12345678-9abc-def0-0102-030405060708", 1, 0);
    public static readonly SyntaxId Second = new("87654321-0fed-cba9-0807-060504030201", 2, 0);
    public static readonly SyntaxId Unknown = new("00000001-0002-0003-0404-040404040404", 1, 0);
    public static readonly TimeSpan Limit = TimeSpan.FromSeconds(20);
    public static readonly NetworkCredential Alice = new("alice", "Passw0rd!", "EXAMPLE");

    private readonly ConcurrentDictionary<uint, TaskCompletionSource> _gates = new();
    private int _lastGate;

    public SyntaxId Interface => syntax;

    /// <summary>Whether <see cref="Scale"/> sent part of its response before the end of its request.</summary>
    public bool HasRespondedEarly { get; private set; }

    /// <summary>Ends when <see cref="Waiting"/> starts to wait.</summary>
    public TaskCompletionSource Waits { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Ends when <see cref="Endless"/> or <see cref="Waiting"/> learns that the client left.</summary>
    public TaskCompletionSource Left { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>A stub for <see cref="Gated"/> or <see cref="Blocking"/>, and its number.</summary>
    public (uint Number, byte[] Stub) CreateGate(params byte[] stub)
    {
        var number = (uint)Interlocked.Increment(ref _lastGate);
        return (number, [.. BitConverter.GetBytes(number), .. stub]);
    }

    public void Open(uint number) => Gate(number).TrySetResult();

    public bool IsStreaming(ushort opnum) => opnum is Scale or EchoStream or Endless;

    public async ValueTask<byte[]> CallAsync(
        RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        switch (call.Opnum)
        {
            case Echo or EchoAgain:
                return stub.ToArray();
            case WhoAmI:
                return Encoding.UTF8.GetBytes(call.Client ?? "");
            case Fail:
                throw RpcException.Fault("Fail", Failure);
            case Describe:
                return [call.Syntax == NdrSyntax.Ndr64 ? (byte)1 : (byte)0, (byte)call.AuthLevel];
            case Verified:
                return [call.IsVerified ? (byte)1 : (byte)0];
            case Gated:
                await Gate(BinaryPrimitives.ReadUInt32LittleEndian(stub.Span)).Task.WaitAsync(Limit, cancellationToken);
                return stub.ToArray();
            case Blocking:
                Assert.True(Gate(BinaryPrimitives.ReadUInt32LittleEndian(stub.Span)).Task.Wait(Limit));
                return stub.ToArray();
            case Waiting:
                Waits.TrySetResult();
                try
                {
                    await Task.Delay(Timeout.Infinite, cancellationToken);
                }
                finally
                {
                    Left.TrySetResult();
                }

                return [];
            case Download:
                return new byte[BinaryPrimitives.ReadInt32LittleEndian(stub.Span)];
            case Broken:
                throw new InvalidOperationException("a bug in the service");
            default:
                throw RpcException.Fault($"opnum {call.Opnum}", RpcStatus.NcaSOpRngError);
        }
    }

    public Task CallStreamingAsync(
        RpcCall call, StubInput input, StubOutput output, CancellationToken cancellationToken) => call.Opnum switch
        {
            Scale => ScaleAsync(call, input, output),
            EchoStream => EchoAsync(input, output),
            _ => SendEndlesslyAsync(output),
        };

    private static async Task EchoAsync(StubInput input, StubOutput output)
    {
        var stub = new List<byte>();
        while (await input.ReadAsync() is { } part)
        {
            stub.AddRange(part);
        }

        await output.SendAsync([.. stub]);
    }

    /// <summary>Scales each chunk of the pipe, and sends it back as soon as it is decoded.</summary>
    private async Task ScaleAsync(RpcCall call, StubInput input, StubOutput output)
    {
        var decoder = new NdrStreamDecoder(call.Syntax);
        uint factor;
        while (!decoder.TryReadValue(U32, out factor))
        {
            decoder.Feed(await input.ReadAsync() ?? throw new WireFormatException("the request is cut"));
        }

        var encoder = new NdrEncoder(call.Syntax);
        var count = 0u;
        while (true)
        {
            var read = decoder.ReadPipeChunk(U32, out var chunk);
            if (read == NdrPipeRead.End)
            {
                break;
            }

            if (read == NdrPipeRead.NeedMore)
            {
                decoder.Feed(await input.ReadAsync() ?? throw new WireFormatException("the request is cut"));
                continue;
            }

            count += (uint)chunk.Length;
            encoder.WritePipeChunk(U32, [.. chunk.Select(v => unchecked(v * factor))]);
            HasRespondedEarly |= !input.IsComplete;
            if (!await output.SendAsync(encoder.TakeWritten()))
            {
                return;
            }
        }

        encoder.WritePipeEnd(U32);
        encoder.WriteValue(U32, count);
        await output.SendAsync(encoder.ToArray());
    }

    private async Task SendEndlesslyAsync(StubOutput output)
    {
        // Each part is more than a fragment: some of it is sent at once.
        while (await output.SendAsync(new byte[8000]))
        {
            await Task.Delay(1);
        }

        Left.TrySetResult();
    }

    private TaskCompletionSource Gate(uint number) =>
        _gates.GetOrAdd(number, _ => new(TaskCreationOptions.RunContinuationsAsynchronously));
}
