using System.IO.Pipes;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Connector;

namespace Devolutions.IronSql;

/// <summary>
/// The bytes under the TDS packets. Every operation takes <c>async</c>: without it, it is really synchronous, and its task
/// is complete when it returns.
/// </summary>
internal abstract class Transport
{
    public abstract bool IsEncrypted { get; }

    /// <summary>Reads some bytes; 0 at the end. One reader at a time.</summary>
    public abstract ValueTask<int> Read(bool async, Memory<byte> buffer);

    /// <summary>
    /// Writes one packet, whole, and flushes it. SQL Server reads one packet per TLS record: a record that holds part of a
    /// packet, or two packets, ends the session (error 4014). One writer at a time, along with a reader.
    /// </summary>
    public abstract ValueTask Write(bool async, ReadOnlyMemory<byte> packet);

    /// <summary>
    /// Whether an idle connection is still open, without waiting. No data is expected then, so data also means that it is
    /// of no more use.
    /// </summary>
    public abstract bool IsAlive();

    /// <summary>
    /// Closes the connection from any thread: the operations in progress fail. That is how a timeout ends one that waits,
    /// synchronous or not.
    /// </summary>
    public abstract void Abort();

    /// <summary>Closes the connection, or this session of it.</summary>
    public abstract ValueTask Close(bool async);
}

/// <summary>A connection of its own.</summary>
/// <param name="stream">The stream to read and write: TLS, or the connection itself.</param>
/// <param name="connection">The connection.</param>
internal sealed partial class StreamTransport(Stream stream, Stream connection, bool encrypted) : Transport
{
    /// <summary>Null with TLS, which reads ahead under it: see <see cref="PreLoginStream"/>.</summary>
    private readonly ReadAhead? _ahead = ReferenceEquals(stream, connection) ? new ReadAhead(stream) : null;

    public override bool IsEncrypted => encrypted;

    public override ValueTask<int> Read(bool async, Memory<byte> buffer) =>
        async
            ? _ahead?.ReadAsync(buffer) ?? stream.ReadAsync(buffer)
            : new ValueTask<int>(_ahead?.Read(buffer.Span) ?? stream.Read(buffer.Span));

    public override async ValueTask Write(bool async, ReadOnlyMemory<byte> packet)
    {
        if (async)
        {
            await stream.WriteAsync(packet).ConfigureAwait(false);
            await stream.FlushAsync().ConfigureAwait(false);
        }
        else
        {
            stream.Write(packet.Span);
            stream.Flush();
        }
    }

    public override bool IsAlive()
    {
        if (_ahead is { HasData: true })
        {
            return false;
        }

        try
        {
            return connection switch
            {
                NetworkStream network => !network.Socket.Poll(0, SelectMode.SelectRead),
                NamedPipeClientStream pipe when OperatingSystem.IsWindows() =>
                    PeekNamedPipe(pipe.SafePipeHandle, 0, 0, 0, out var available, 0) && available == 0,

                // Nothing tells for the stream of an application, short of reading it.
                _ => connection.CanRead,
            };
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            return false;
        }
    }

    public override void Abort() => connection.Dispose();

    /// <summary>
    /// Ends the connection after requests whose responses nobody waits for, which the server still gets. To be closed then.
    /// </summary>
    /// <param name="reading">What still reads the responses. It may fail once TLS ended.</param>
    /// <param name="cancellationToken">Gives up.</param>
    public async Task EndAsync(Task reading, CancellationToken cancellationToken)
    {
        if (!ReferenceEquals(stream, connection))
        {
            await LastWrites.EndWritingAsync(stream, cancellationToken).ConfigureAwait(false);
        }

        await LastWrites.CloseAsync(connection, SettleAsync(), null, cancellationToken).ConfigureAwait(false);

        // The connection is still to be read when only TLS is over.
        async Task SettleAsync() => await reading.ConfigureAwait(ConfigureAwaitOptions.SuppressThrowing);
    }

    public override async ValueTask Close(bool async)
    {
        try
        {
            if (async)
            {
                await connection.DisposeAsync().ConfigureAwait(false);
            }
            else
            {
                connection.Dispose();
            }
        }
        catch (IOException)
        {
            // It was going away anyway.
        }

        if (ReferenceEquals(stream, connection))
        {
            return;
        }

        try
        {
            stream.Dispose(); // Only its keys are left.
        }
        catch (ObjectDisposedException)
        {
            // TLS flushes the connection when it closes, which a closed pipe does not accept.
        }
    }

    [SupportedOSPlatform("windows")]
    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PeekNamedPipe(SafeHandle pipe, nint buffer, uint size, nint read, out uint available, nint left);
}
