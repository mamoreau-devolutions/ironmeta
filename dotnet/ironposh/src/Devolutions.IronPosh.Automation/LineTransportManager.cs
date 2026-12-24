using System.IO.Pipelines;
using System.Management.Automation.Internal;
using System.Management.Automation.Remoting;
using System.Management.Automation.Remoting.Client;
using System.Text;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronPosh.Server;

namespace Devolutions.IronPosh.Automation;

/// <summary>
/// The transport that every PowerShell 7 allows: it writes and reads the lines of <c>pwsh -s</c>. An
/// <see cref="OutOfProcessServer"/> in memory turns them into the calls of a transport.
/// </summary>
internal sealed class LineTransportManager(Guid runspaceId, IPsrpTransport transport, PSRemotingCryptoHelper cryptoHelper)
    : ClientSessionTransportManagerBase(runspaceId, cryptoHelper)
{
    private readonly Pipe _toServer = new();
    private readonly Pipe _fromServer = new();
    private readonly CancellationTokenSource _ending = new();
    private Task _serving = Task.CompletedTask;
    private bool _isClosing;
    private int _isEnded;

    public override void CreateAsync()
    {
        _serving = Task.Run(ServeAsync);
        SetMessageWriter(new StreamWriter(_toServer.Writer.AsStream()) { AutoFlush = true });

        // PowerShell calls the host on this thread, which may wait for the user.
        new Thread(Read) { IsBackground = true, Name = "IronPosh session" }.Start();
        SendOneItem();
    }

    private async Task ServeAsync()
    {
        try
        {
            await OutOfProcessServer.RunAsync(
                _toServer.Reader.AsStream(), _fromServer.Writer.AsStream(), transport, _ending.Token).ConfigureAwait(false);
            if (!Volatile.Read(ref _isClosing))
            {
                Fail(new IOException("the server ended the session"));
            }
        }
        catch (Exception e) when (!_ending.IsCancellationRequested)
        {
            Fail(e);
            await AnswerAsync().ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // PowerShell is done with it.
        }

        await _fromServer.Writer.CompleteAsync().ConfigureAwait(false);
        await _toServer.Reader.CompleteAsync().ConfigureAwait(false);
    }

    private void Fail(Exception failure) => RaiseErrorHandler(new TransportErrorOccuredEventArgs(
        new PSRemotingTransportException(failure.Message, failure), TransportMethodEnum.ReceiveShellOutputEx));

    /// <summary>
    /// Confirms what PowerShell closes after the session was lost: it waits a minute for each answer that does not come.
    /// </summary>
    private async Task AnswerAsync()
    {
        try
        {
            if (Volatile.Read(ref _isClosing))
            {
                // The server may have had this one.
                await ConfirmAsync(OutOfProcessPacketKind.CloseAck, Guid.Empty).ConfigureAwait(false);
            }

            var reader = new LineReader(_toServer.Reader.AsStream());
            while (await reader.ReadLineAsync(_ending.Token).ConfigureAwait(false) is { } line)
            {
                OutOfProcessPacket packet;
                try
                {
                    packet = OutOfProcessPacket.Decode(line);
                }
                catch (PsrpException)
                {
                    // The rest of a line that the server had begun to read.
                    continue;
                }

                if (packet.Kind is OutOfProcessPacketKind.Close or OutOfProcessPacketKind.Signal)
                {
                    await ConfirmAsync(
                        packet.Kind == OutOfProcessPacketKind.Close ? OutOfProcessPacketKind.CloseAck : OutOfProcessPacketKind.SignalAck,
                        packet.Id).ConfigureAwait(false);
                }
            }
        }
        catch (Exception e) when (e is IOException or OperationCanceledException)
        {
            // PowerShell is done with it.
        }
    }

    private async Task ConfirmAsync(OutOfProcessPacketKind kind, Guid id)
    {
        await _fromServer.Writer.WriteAsync(
            Encoding.UTF8.GetBytes(new OutOfProcessPacket(kind, id).Encode() + "\n"), _ending.Token).ConfigureAwait(false);
    }

    public override void CloseAsync()
    {
        Volatile.Write(ref _isClosing, true);
        base.CloseAsync();
    }

    private void Read()
    {
        using var reader = new StreamReader(_fromServer.Reader.AsStream());
        try
        {
            while (reader.ReadLine() is { } line)
            {
                HandleOutputDataReceived(line);
            }
        }
        catch (Exception e) when (e is IOException or ObjectDisposedException or InvalidOperationException or OperationCanceledException)
        {
            // It has ended.
        }
    }

    /// <summary>PowerShell calls this when the server has closed the session, or does not answer.</summary>
    protected override void CleanupConnection()
    {
        if (Interlocked.Exchange(ref _isEnded, 1) == 0)
        {
            _ = Task.Run(async () =>
            {
                await _ending.CancelAsync().ConfigureAwait(false);
                await _serving.ConfigureAwait(false);
                await transport.DisposeAsync().ConfigureAwait(false);
            });
        }
    }
}
