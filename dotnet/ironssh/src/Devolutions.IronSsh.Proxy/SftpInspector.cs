using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Sftp;

namespace Devolutions.IronSsh.Proxy;

/// <summary>Reads the SFTP packets of a channel, both ways, for the filter.</summary>
internal sealed class SftpInspector(ChannelId channel, ProxyFilter filter)
{
    private readonly SftpPacketReader _requests = new();
    private readonly SftpPacketReader _responses = new();
    private readonly WireWriter _refusals = new();
    private bool _isInitSeen;
    private bool _isVersionSeen;

    /// <summary>The bytes of the refusals that <see cref="TakeRefusals"/> did not give yet.</summary>
    public int Held => _refusals.Length;

    /// <summary>After an answer that does not parse, they go on without inspection.</summary>
    private bool _isResponseBroken;

    /// <summary>
    /// The requests among the data of the client that the filter lets through; the others are answered by
    /// <see cref="TakeRefusals"/>. Null when it is not SFTP: nothing may slip past the filter.
    /// </summary>
    public byte[]? InspectRequests(ReadOnlySpan<byte> data)
    {
        var allowed = new WireWriter();
        try
        {
            _requests.Push(data);
            while (_requests.TryRead(out var packet))
            {
                if (!_isInitSeen)
                {
                    // The only packet that goes through without the filter.
                    if (packet[0] != SftpPacketType.Init)
                    {
                        return null;
                    }

                    _isInitSeen = true;
                }
                else if (packet[0] is > SftpPacketType.Symlink and not SftpPacketType.Extended && packet.Length >= 5)
                {
                    // The filter cannot judge a request of an unknown type: the client hears that it is not supported, as it
                    // would from a server.
                    Refuse(BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(1)), SftpStatus.OpUnsupported, "not known to the proxy");
                    continue;
                }
                else
                {
                    var (id, request) = SftpRequest.DecodePacket(packet);
                    if (!filter.AllowSftpRequest(channel, id, request))
                    {
                        Refuse(id, SftpStatus.PermissionDenied, "refused by the proxy");
                        continue;
                    }
                }

                allowed.WriteUInt32BigEndian((uint)packet.Length);
                allowed.WriteBytes(packet);
            }
        }
        catch (WireFormatException)
        {
            return null;
        }

        return allowed.ToArray();
    }

    /// <summary>Shows the answers of the server to the filter. They go through as they are.</summary>
    public void InspectResponses(ReadOnlySpan<byte> data)
    {
        if (_isResponseBroken)
        {
            return;
        }

        try
        {
            _responses.Push(data);
            while (_responses.TryRead(out var packet))
            {
                if (!_isVersionSeen)
                {
                    _isVersionSeen = true;
                    continue;
                }

                var (id, response) = SftpResponse.DecodePacket(packet);
                filter.OnSftpResponse(channel, id, response);
            }
        }
        catch (WireFormatException)
        {
            _isResponseBroken = true;
        }
    }

    /// <summary>
    /// The answers to the requests that were refused, once those of the server are between two packets: in the middle of one,
    /// they would break the client's stream, and nothing comes before the version.
    /// </summary>
    public byte[] TakeRefusals()
    {
        var isBetween = _isResponseBroken || (_isVersionSeen && _responses.Buffered == 0);
        if (_refusals.Length == 0 || !isBetween)
        {
            return [];
        }

        var refusals = _refusals.ToArray();
        _refusals.Clear();
        return refusals;
    }

    private void Refuse(uint id, SftpStatus status, string message) =>
        _refusals.WriteBytes(new SftpResponse.Status(status, message).EncodePacket(id));
}
