using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Sftp;

/// <summary>
/// The server side of SFTP version 3, without I/O: it decodes requests, keeps the open handles and encodes the
/// replies, and an <see cref="SftpFileSystem"/> does the work. Give <see cref="Receive"/> the bytes of the <c>sftp</c>
/// subsystem's channel, and send what <see cref="TryTakeReply"/> or <see cref="TakeOutput"/> gives. Disposing it
/// closes the open files.
/// </summary>
/// <remarks>Not thread-safe. Calls block as long as the file system does.</remarks>
public sealed class SftpServer : IDisposable
{
    /// <summary>
    /// Reads are capped at this length (OpenSSH's own limit is 255 KiB), so that a reply fits in a packet.
    /// </summary>
    public const int MaxReadLength = 255 * 1024;

    /// <summary>The default of <see cref="MaxHandles"/>, as many as OpenSSH's server keeps.</summary>
    public const int DefaultMaxHandles = 512;

    /// <summary>
    /// Requests wait while more bytes of replies than this are queued: small reads ask for far more than they weigh.
    /// </summary>
    private const int MaxQueuedReplies = 1024 * 1024;

    /// <summary><c>copy-data</c> reads and writes this much at a time.</summary>
    private const int CopyChunk = 64 * 1024;

    private readonly SftpPacketReader _reader = new();
    private readonly Queue<byte[]> _replies = new();

    /// <summary>The open handles: each an <see cref="SftpFile"/> or an <see cref="SftpDirectory"/>.</summary>
    private readonly Dictionary<uint, object> _handles = [];
    private readonly List<string> _extensions;
    private uint _nextHandle;
    private long _queuedBytes;
    private bool _initialized;

    /// <summary>An error met in a request that waited, for the next <see cref="Receive"/>.</summary>
    private WireFormatException? _failure;

    public SftpServer(SftpFileSystem fileSystem)
    {
        FileSystem = fileSystem;
        _extensions = [.. SftpExtensions.All.Where(fileSystem.Serves)];
    }

    public SftpFileSystem FileSystem { get; }

    /// <summary>
    /// The most files and directories open at once; past it, opening fails before reaching the file system.
    /// </summary>
    public int MaxHandles { get; init; } = DefaultMaxHandles;

    /// <summary>
    /// The extensions announced and served: by default all of <see cref="SftpExtensions.All"/> that the file system
    /// <see cref="SftpFileSystem.Serves"/>. Setting it keeps only the ones listed; others listed are ignored.
    /// </summary>
    public IReadOnlyList<string> Extensions
    {
        get => _extensions;
        init => _extensions.RemoveAll(name => !value.Contains(name));
    }

    /// <summary>
    /// Takes bytes from the client and answers every whole packet. While over 1 MiB of replies are queued, the requests
    /// left wait, and taking replies goes on with them: take every reply before reading more.
    /// </summary>
    /// <exception cref="WireFormatException">
    /// Bad framing, or no <c>SSH_FXP_INIT</c> first: the session should end. An error in a request that waited is
    /// reported by the next call.
    /// </exception>
    public void Receive(ReadOnlySpan<byte> data)
    {
        if (_failure is { } failure)
        {
            _failure = null;
            throw failure;
        }

        _reader.Push(data);
        AnswerRequests();
    }

    /// <summary>Takes the next reply, a whole packet, in the order of the requests.</summary>
    public bool TryTakeReply([NotNullWhen(true)] out byte[]? packet)
    {
        if (!_replies.TryDequeue(out packet))
        {
            return false;
        }

        _queuedBytes -= packet.Length;
        if (_failure is null)
        {
            try
            {
                AnswerRequests();
            }
            catch (WireFormatException e)
            {
                _failure = e;
            }
        }

        return true;
    }

    /// <summary>The replies to every request received so far, concatenated.</summary>
    public byte[] TakeOutput()
    {
        var output = new WireWriter();
        while (TryTakeReply(out var packet))
        {
            output.WriteBytes(packet);
        }

        return output.ToArray();
    }

    /// <summary>Answers one request; the replies to <see cref="Receive"/> come from here.</summary>
    public SftpResponse Handle(SftpRequest request)
    {
        try
        {
            return Execute(request);
        }
        catch (Exception e) when (SftpException.StatusOf(e) is not null)
        {
            return StatusReply(SftpException.StatusOf(e)!.Value);
        }
    }

    /// <summary>Closes the open files and directories.</summary>
    public void Dispose()
    {
        var handles = _handles.Values.ToArray();
        _handles.Clear();
        foreach (var handle in handles)
        {
            try
            {
                Close(handle);
            }
            catch (Exception e) when (SftpException.StatusOf(e) is not null)
            {
                // Errors closing at the end of a session have nobody to go to.
            }
        }
    }

    private static SftpResponse.Status StatusReply(SftpStatus status) => new(status, status.GetDescription());

    private static SftpResponse.Name NameReply(string path) => new([new SftpName(path, SftpPath.ToDisplay(path), SftpAttributes.None)]);

    private static void Close(object handle)
    {
        if (handle is SftpFile file)
        {
            file.Close();
        }
        else
        {
            ((SftpDirectory)handle).Close();
        }
    }

    private static bool IsKnownRequest(byte type) =>
        type is (>= SftpPacketType.Open and <= SftpPacketType.Symlink) or SftpPacketType.Extended;

    /// <summary>
    /// The version announced for an extension, as OpenSSH's server does; its client checks the one of <c>statvfs</c>.
    /// </summary>
    private static string VersionOf(string extension) =>
        extension is SftpExtensions.Statvfs or SftpExtensions.Fstatvfs ? "2" : "1";

    /// <summary>Answers the requests received, as long as few replies are queued.</summary>
    private void AnswerRequests()
    {
        while (_queuedBytes < MaxQueuedReplies && _reader.TryRead(out var packet))
        {
            var reply = _initialized ? Answer(packet) : Initialize(packet);
            _queuedBytes += reply.Length;
            _replies.Enqueue(reply);
        }
    }

    private byte[] Initialize(byte[] packet)
    {
        var init = SftpHello.DecodePacket(packet, SftpPacketType.Init);
        _initialized = true;
        return new SftpHello(
            Math.Min(init.Version, SftpProtocol.Version),
            [.. _extensions.Select(name => (name, VersionOf(name)))]).EncodePacket(SftpPacketType.Version);
    }

    private byte[] Answer(byte[] packet)
    {
        uint id;
        SftpRequest request;
        try
        {
            (id, request) = SftpRequest.DecodePacket(packet);
        }
        catch (WireFormatException) when (packet.Length >= 5 && packet[0] >= SftpPacketType.Open)
        {
            // A request that does not decode still has an id to answer.
            id = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(1));
            return StatusReply(IsKnownRequest(packet[0]) ? SftpStatus.BadMessage : SftpStatus.OpUnsupported)
                .EncodePacket(id);
        }

        var response = Handle(request);
        try
        {
            var reply = response.EncodePacket(id);
            if (reply.Length <= SftpProtocol.MaxPacketLength)
            {
                return reply;
            }
        }
        catch (ArgumentException)
        {
            // The file system gave a name that UTF-8 cannot encode.
        }

        // A reply over the packet limit (the canonical form of a path of 200 KB) fails that request only.
        return StatusReply(SftpStatus.Failure).EncodePacket(id);
    }

    private SftpResponse Execute(SftpRequest request)
    {
        switch (request)
        {
            case SftpRequest.Open or SftpRequest.Opendir when _handles.Count >= MaxHandles:
                return StatusReply(SftpStatus.Failure);
            case SftpRequest.Open r:
                return NewHandle(FileSystem.Open(r.Path, r.Flags, r.Attributes));
            case SftpRequest.Opendir r:
                return NewHandle(FileSystem.OpenDirectory(r.Path));
            case SftpRequest.Close r:
                var closed = Get<object>(r.Handle);
                _handles.Remove(BinaryPrimitives.ReadUInt32BigEndian(r.Handle));
                Close(closed);
                break;
            case SftpRequest.Read r:
                var length = (int)Math.Min(r.Length, MaxReadLength);
                var file = Get<SftpFile>(r.Handle);
                // Nothing asked for is neither the end of the file nor an error of one open for writing, as in OpenSSH.
                if (length == 0)
                {
                    return new SftpResponse.Data([]);
                }

                var data = file.Read(r.Offset, length);
                return data.Length == 0
                    ? StatusReply(SftpStatus.Eof)
                    : new SftpResponse.Data(data.Length <= length ? data : data[..length]);
            case SftpRequest.Write r:
                Get<SftpFile>(r.Handle).Write(r.Offset, r.Data);
                break;
            case SftpRequest.Fstat r:
                return new SftpResponse.Attributes(Get<SftpFile>(r.Handle).GetAttributes());
            case SftpRequest.Fsetstat r:
                Get<SftpFile>(r.Handle).SetAttributes(r.Attributes);
                break;
            case SftpRequest.Readdir r:
                var entries = Get<SftpDirectory>(r.Handle).ReadEntries();
                return entries.Count == 0 ? StatusReply(SftpStatus.Eof) : new SftpResponse.Name(entries);
            case SftpRequest.Stat r:
                return new SftpResponse.Attributes(FileSystem.GetAttributes(r.Path));
            case SftpRequest.Lstat r:
                return new SftpResponse.Attributes(FileSystem.GetLinkAttributes(r.Path));
            case SftpRequest.Setstat r:
                FileSystem.SetAttributes(r.Path, r.Attributes);
                break;
            case SftpRequest.Remove r:
                FileSystem.RemoveFile(r.Path);
                break;
            case SftpRequest.Mkdir r:
                FileSystem.CreateDirectory(r.Path, r.Attributes);
                break;
            case SftpRequest.Rmdir r:
                FileSystem.RemoveDirectory(r.Path);
                break;
            case SftpRequest.Realpath r:
                return NameReply(FileSystem.GetRealPath(r.Path));
            case SftpRequest.Rename r:
                FileSystem.Rename(r.From, r.To, overwrite: false);
                break;
            case SftpRequest.Readlink r:
                return NameReply(FileSystem.ReadLink(r.Path));
            case SftpRequest.Symlink r:
                FileSystem.CreateSymbolicLink(r.Link, r.Target);
                break;
            case SftpRequest.Extended r:
                return ExecuteExtended(r);
        }

        return StatusReply(SftpStatus.Ok);
    }

    private SftpResponse ExecuteExtended(SftpRequest.Extended extended)
    {
        if (!_extensions.Contains(extended.Name))
        {
            return StatusReply(SftpStatus.OpUnsupported);
        }

        SftpExtendedRequest? request;
        try
        {
            request = SftpExtendedRequest.FromRequest(extended);
        }
        catch (WireFormatException)
        {
            return StatusReply(SftpStatus.BadMessage);
        }

        switch (request)
        {
            case SftpExtendedRequest.PosixRename r:
                FileSystem.Rename(r.From, r.To, overwrite: true);
                break;
            case SftpExtendedRequest.Hardlink r:
                FileSystem.CreateHardLink(r.Existing, r.New);
                break;
            case SftpExtendedRequest.Fsync r:
                Get<SftpFile>(r.Handle).Flush();
                break;
            case SftpExtendedRequest.Lsetstat r:
                FileSystem.SetLinkAttributes(r.Path, r.Attributes);
                break;
            case SftpExtendedRequest.ExpandPath r:
                return NameReply(ExpandPath(r.Path));
            case SftpExtendedRequest.Statvfs r:
                return new SftpResponse.ExtendedReply(FileSystem.GetStatistics(r.Path).Encode());
            case SftpExtendedRequest.Fstatvfs r:
                return new SftpResponse.ExtendedReply(Get<SftpFile>(r.Handle).GetStatistics().Encode());
            case SftpExtendedRequest.HomeDirectory r:
                return NameReply(FileSystem.GetHomeDirectory(r.User));
            case SftpExtendedRequest.CopyData r:
                CopyData(r);
                break;
            case SftpExtendedRequest.Limits:
                return new SftpResponse.ExtendedReply(new SftpLimits(
                    SftpProtocol.MaxPacketLength,
                    MaxReadLength,
                    MaxReadLength,
                    (ulong)Math.Max(MaxHandles, 0)).Encode());
            default:
                return StatusReply(SftpStatus.OpUnsupported);
        }

        return StatusReply(SftpStatus.Ok);
    }

    /// <summary>
    /// The canonical path, with a leading <c>~</c> or <c>~user</c> standing for the home directory. For a file system
    /// that names none, <c>~</c> is the working directory, as OpenSSH's server starts in the user's home.
    /// </summary>
    private string ExpandPath(string path)
    {
        if (!path.StartsWith('~'))
        {
            return FileSystem.GetRealPath(path);
        }

        var slash = path.IndexOf('/');
        var user = slash < 0 ? path[1..] : path[1..slash];
        var tail = slash < 0 ? string.Empty : path[(slash + 1)..];
        string home;
        try
        {
            home = FileSystem.GetHomeDirectory(user);
        }
        catch (SftpException e) when (e.Status == SftpStatus.OpUnsupported && user.Length == 0)
        {
            home = ".";
        }

        return FileSystem.GetRealPath($"{home}/{tail}");
    }

    /// <summary>
    /// Copies through the file system's reads and writes. Overlapping ranges of one handle are refused, as by OpenSSH.
    /// </summary>
    private void CopyData(SftpExtendedRequest.CopyData request)
    {
        var source = Get<SftpFile>(request.From);
        var target = Get<SftpFile>(request.To);
        var toEnd = request.Length == 0;
        if (ReferenceEquals(source, target)
            && request.FromOffset < End(request.ToOffset)
            && request.ToOffset < End(request.FromOffset))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        // The end of the source is where it is now: with two handles on one file, copying past it would otherwise grow the
        // source as fast as it is read, as far as the length goes.
        var size = source.GetAttributes().Size ?? throw new SftpException(SftpStatus.Failure);
        var available = size - Math.Min(size, request.FromOffset);
        var length = toEnd ? available : Math.Min(request.Length, available);

        for (var copied = 0UL; copied < length;)
        {
            var data = source.Read(
                SaturatingAdd(request.FromOffset, copied),
                (int)Math.Min(length - copied, CopyChunk));
            if (data.Length == 0)
            {
                // The source ended: fine for "to the end", short otherwise.
                if (toEnd)
                {
                    return;
                }

                throw new SftpException(SftpStatus.Eof);
            }

            target.Write(SaturatingAdd(request.ToOffset, copied), data);
            copied += (ulong)data.Length;
        }

        if (length < request.Length)
        {
            throw new SftpException(SftpStatus.Eof);
        }

        ulong End(ulong offset) => toEnd ? ulong.MaxValue : SaturatingAdd(offset, request.Length);

        static ulong SaturatingAdd(ulong a, ulong b) => a > ulong.MaxValue - b ? ulong.MaxValue : a + b;
    }

    private SftpResponse.Handle NewHandle(object opened)
    {
        // Numbers are not reused while open, even after wrapping around.
        while (!_handles.TryAdd(_nextHandle, opened))
        {
            _nextHandle = unchecked(_nextHandle + 1);
        }

        var handle = new byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(handle, _nextHandle);
        _nextHandle = unchecked(_nextHandle + 1);
        return new SftpResponse.Handle(handle);
    }

    /// <summary>What is open under a handle; fails when there is nothing, or something else.</summary>
    private T Get<T>(byte[] handle)
        where T : class =>
        handle.Length == sizeof(uint)
        && _handles.TryGetValue(BinaryPrimitives.ReadUInt32BigEndian(handle), out var opened)
        && opened is T result
            ? result
            : throw new SftpException(SftpStatus.Failure);
}
