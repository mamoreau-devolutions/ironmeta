using System.Net;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>Reads, writes, locks, notifications, and the control codes.</summary>
internal sealed partial class ServerConnection
{
    private Reply Close(in Request request, CloseRequest close)
    {
        var open = FindOpen(request, close.FileId);
        var response = new CloseResponse();
        if ((close.Flags & CloseFlags.PostQueryAttributes) != 0 && open.File is { } file
            && Attempt(() => new Reply(AttributesOf(file.Path))) is { Body: CloseResponse attributes })
        {
            response = attributes;
        }

        _state.FinishOpen(open);
        return new Reply(response);
    }

    private static CloseResponse AttributesOf(string path)
    {
        var metadata = FileMetadata.Get(path);
        return new CloseResponse
        {
            Flags = CloseFlags.PostQueryAttributes,
            CreationTime = metadata.CreationTime,
            LastAccessTime = metadata.LastAccessTime,
            LastWriteTime = metadata.LastWriteTime,
            ChangeTime = metadata.LastWriteTime,
            AllocationSize = metadata.AllocationSize,
            EndOfFile = metadata.EndOfFile,
            FileAttributes = metadata.Attributes,
        };
    }

    private static Reply Flush(in Request request, FlushRequest flush)
    {
        var open = FindOpen(request, flush.FileId);

        // The same bits are FILE_ADD_FILE and FILE_ADD_SUBDIRECTORY on a directory.
        if (open.Pipe is null && (open.Access & WriteData) == 0)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        if (open.Handle is { } handle && (open.Access & WriteData) != 0)
        {
            RandomAccess.FlushToDisk(handle);
        }

        return new Reply(new FlushResponse());
    }

    private Reply Read(in Request request, ReadRequest read)
    {
        if (read.Length > Settled.MaxIO)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        var open = FindOpen(request, read.FileId);
        if ((open.Access & (AccessMask.FileReadData | AccessMask.FileExecute)) == 0)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        if (open.Pipe is not null)
        {
            // Inside a compound, a READ that finds no message fails at once.
            return ReadPipe(
                request, open, read.Length, static data => new ReadResponse { Data = data }, NtStatus.PipeEmpty);
        }

        if (IsPastLargestFile(read.Offset, read.Length))
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        if (open is not { File: { } file, Handle: { } handle })
        {
            throw new StatusException(NtStatus.InvalidDeviceRequest);
        }

        if (file.Locks.Forbid(open, read.Offset, read.Length, write: false))
        {
            throw new StatusException(NtStatus.FileLockConflict);
        }

        // No larger than what the file has.
        var available = Math.Max(RandomAccess.GetLength(handle) - (long)read.Offset, 0);
        var data = new byte[Math.Min(available, read.Length)];
        var filled = 0;
        while (filled < data.Length
            && RandomAccess.Read(handle, data.AsSpan(filled), (long)read.Offset + filled) is > 0 and var count)
        {
            filled += count;
        }

        return (filled == 0 && read.Length > 0) || (uint)filled < read.MinimumCount
            ? throw new StatusException(NtStatus.EndOfFile)
            : new Reply(new ReadResponse { Data = data.AsMemory(0, filled) });
    }

    /// <summary>
    /// Reads the next message of a pipe. A request that finds none waits for one, as on a pipe in blocking mode
    /// ([MS-SMB2] 3.3.5.12), and so does one that comes after others that wait: the next message is theirs. Inside a
    /// compound it gets <paramref name="empty"/>.
    /// </summary>
    private Reply ReadPipe(
        in Request request,
        Open open,
        uint length,
        Func<ReadOnlyMemory<byte>, ResponseBody> respond,
        NtStatus empty)
    {
        var pipe = open.Pipe!;
        Reply? TryRead() => open.IsClosed ? Reply.Error(NtStatus.PipeBroken)
            : pipe.Read(length) is { } message
                ? new Reply(message.More ? NtStatus.BufferOverflow : NtStatus.Success, respond(message.Data))
            : null;

        if (!_pending.Exists(pending => pending.Pipe == pipe) && TryRead() is { } reply)
        {
            return reply;
        }

        return !request.IsCompound ? GoAsync(request, TryRead, pipe: pipe)
            : empty == NtStatus.Success ? new Reply(respond(ReadOnlyMemory<byte>.Empty))
            : Reply.Error(empty);
    }

    private Reply Write(in Request request, WriteRequest write)
    {
        if ((uint)write.Data.Length > Settled.MaxIO)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        var open = FindOpen(request, write.FileId);
        if ((open.Access & WriteData) == 0)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        var response = new Reply(new WriteResponse { Count = (uint)write.Data.Length });
        if (open.Pipe is { } pipe)
        {
            pipe.Write(write.Data.Span);

            // For the reads that wait.
            Wake();
            return response;
        }

        if (open is not { File: { } file, Handle: { } handle })
        {
            throw new StatusException(NtStatus.InvalidDeviceRequest);
        }

        var atTheEnd = write.Offset == ulong.MaxValue;
        if (!atTheEnd && IsPastLargestFile(write.Offset, (uint)write.Data.Length))
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        // [MS-FSA] 2.1.5.4: nothing is written, so nothing changes for the others.
        if (write.Data.IsEmpty)
        {
            return response;
        }

        var offset = atTheEnd ? RandomAccess.GetLength(handle) : (long)write.Offset;
        if (file.Locks.Forbid(open, (ulong)offset, (uint)write.Data.Length, write: true))
        {
            throw new StatusException(NtStatus.FileLockConflict);
        }

        RandomAccess.Write(handle, write.Data.Span, offset);
        file.BreakReads(open.Requester, open);
        _state.CloseLostDurable(file);
        _state.Record(CompletionFilter.Size | CompletionFilter.LastWrite, (file.Path, FileAction.Modified));
        return response;
    }

    /// <summary>
    /// LOCK ([MS-SMB2] 3.3.5.14). A lock that has to wait completes when the range is released, or on CANCEL.
    /// </summary>
    private Reply LockRanges(in Request request, LockRequest locks)
    {
        var open = FindOpen(request, locks.FileId);

        // [MS-FSA] 2.1.5.8: directories have no ranges to lock.
        if (open.IsDirectory)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        if (open.File is not { } file)
        {
            throw new StatusException(NtStatus.InvalidDeviceRequest);
        }

        var granted = new Reply(new LockResponse());
        uint? sequence = Settled.Dialect != Dialect.Smb202
            && (open.Durable is not null || Offers(Capabilities.MultiChannel))
            ? locks.LockSequence
            : null;
        if (sequence is { } repeated && open.LockSequences.IsRepeated(repeated))
        {
            return granted;
        }

        void Succeeded()
        {
            if (sequence is { } number)
            {
                open.LockSequences.Succeeded(number);
            }
        }

        if (locks.Locks.Count == 0)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        var first = locks.Locks[0].Flags;
        if ((first & LockFlags.Unlock) != 0)
        {
            Unlock(file, open, locks.Locks);
            Succeeded();
            return granted;
        }

        var ranges = locks.Locks.Select(element => RangeOf(element, locks.Locks.Count)).ToArray();

        if (!file.Locks.HasRoom(ranges.Length))
        {
            throw new StatusException(NtStatus.InsufficientResources);
        }

        // [MS-FSA] 2.1.5.8: the others may no longer read the range from their caches.
        file.BreakReads(open.Requester, open);
        _state.CloseLostDurable(file);
        Reply? TryLock()
        {
            if (open.IsClosed)
            {
                return Reply.Error(NtStatus.Cancelled);
            }

            if (!file.Locks.TryLock(open, ranges))
            {
                return null;
            }

            Succeeded();
            return granted;
        }

        return TryLock()
            ?? ((first & LockFlags.FailImmediately) == 0 && !request.IsCompound
                ? GoAsync(request, TryLock)
                : Reply.Error(NtStatus.LockNotGranted));
    }

    private void Unlock(ServerFile file, Open open, IReadOnlyList<LockElement> elements)
    {
        foreach (var element in elements)
        {
            if ((element.Flags & (LockFlags.SharedLock | LockFlags.ExclusiveLock)) != 0)
            {
                throw new StatusException(NtStatus.InvalidParameter);
            }

            if (!file.Locks.Unlock(open, element.Offset, element.Length))
            {
                throw new StatusException(NtStatus.RangeNotLocked);
            }

            _state.Changed();
        }
    }

    private static LockRange RangeOf(LockElement element, int count)
    {
        var kind = element.Flags & ~LockFlags.FailImmediately;
        if (kind is not (LockFlags.SharedLock or LockFlags.ExclusiveLock)
            || (count > 1 && (element.Flags & LockFlags.FailImmediately) == 0))
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        // [MS-FSA] 2.1.5.7: a range whose last byte is past 2^64 - 1.
        return element.Length != 0 && element.Offset > ulong.MaxValue - (element.Length - 1)
            ? throw new StatusException(NtStatus.InvalidLockRange)
            : new LockRange(element.Offset, element.Length, kind == LockFlags.ExclusiveLock);
    }

    /// <summary>
    /// CHANGE_NOTIFY ([MS-SMB2] 3.3.5.19). The first request on a directory handle starts watching it, and the changes
    /// are kept between requests. One with nothing to report yet completes when changes come, when the handle is closed
    /// (<c>STATUS_NOTIFY_CLEANUP</c>, 3.3.5.10) or on CANCEL.
    /// </summary>
    private Reply NotifyChanges(in Request request, ChangeNotifyRequest notify)
    {
        var open = FindOpen(request, notify.FileId);
        if (open is not { IsDirectory: true, File: { } file })
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        if ((open.Access & AccessMask.FileListDirectory) == 0)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        // [MS-FSA] 2.1.5.11: the first request on the handle says what it watches, the later ones do not change it.
        var watch = open.Watch ??= new Watch(
            file.Path, (notify.Flags & ChangeNotifyFlags.WatchTree) != 0, notify.CompletionFilter);
        if (open.DeleteOnClose || file.DeletePending)
        {
            throw new StatusException(NtStatus.DeletePending);
        }

        Reply? TryTake()
        {
            if (open.IsClosed)
            {
                return new Reply(NtStatus.NotifyCleanup, new ChangeNotifyResponse());
            }

            if (watch.MarkedDeleted)
            {
                return Reply.Error(NtStatus.DeletePending);
            }

            if (!watch.HasNews)
            {
                return null;
            }

            var (status, body) = watch.Take(notify.OutputBufferLength);
            return new Reply(status, body);
        }

        return TryTake()
            ?? (request.IsCompound ? Reply.Error(NtStatus.NotSupported) : GoAsync(request, TryTake));
    }

    private Reply Ioctl(in Request request, IoctlRequest ioctl)
    {
        // [MS-SMB2] 3.3.5.15: only FSCTLs, and those that are about no file name none.
        if (ioctl.Flags != IoctlFlags.IsFsctl)
        {
            throw new StatusException(NtStatus.NotSupported);
        }

        var hasFile = ioctl.FileId != FileId.Related;
        if (hasFile && ioctl.ControlCode is ControlCode.DfsGetReferrals or ControlCode.QueryNetworkInterfaceInfo
            or ControlCode.ValidateNegotiateInfo)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        switch (ioctl.ControlCode)
        {
            case ControlCode.ValidateNegotiateInfo:
                return IoctlReply(ioctl, ValidateNegotiation(ioctl));
            case ControlCode.DfsGetReferrals:
                return IoctlReply(ioctl, GetReferrals(ioctl));
            case ControlCode.QueryNetworkInterfaceInfo:
                return IoctlReply(ioctl, GetNetworkInterfaces(ioctl));
            case ControlCode.PipeTransceive:
                var open = FindOpen(request, ioctl.FileId);
                if (open.Pipe is not { } pipe)
                {
                    throw new StatusException(NtStatus.InvalidDeviceRequest);
                }

                pipe.Write(ioctl.Input.Span);

                // For the reads that wait.
                Wake();

                // Inside a compound it gets what there is: nothing.
                return ReadPipe(
                    request,
                    open,
                    ioctl.MaxOutputResponse,
                    data => IoctlReply(ioctl, data).Body,
                    NtStatus.Success);
            default:
                if (hasFile)
                {
                    FindOpen(request, ioctl.FileId);
                }

                throw new StatusException(NtStatus.NotSupported);
        }
    }

    private static Reply IoctlReply(IoctlRequest ioctl, ReadOnlyMemory<byte> output) =>
        new(new IoctlResponse { ControlCode = ioctl.ControlCode, FileId = ioctl.FileId, Output = output });

    /// <summary>
    /// FSCTL_VALIDATE_NEGOTIATE_INFO ([MS-SMB2] 3.3.5.15.12): the connection ends when somebody changed the NEGOTIATE.
    /// </summary>
    private byte[] ValidateNegotiation(IoctlRequest ioctl)
    {
        var negotiated = Settled;
        if (negotiated.Dialect == Dialect.Smb311)
        {
            throw new SmbDisconnectException("VALIDATE_NEGOTIATE_INFO on 3.1.1");
        }

        const int ResponseSize = 24;
        if (ioctl.MaxOutputResponse < ResponseSize)
        {
            throw new SmbDisconnectException("no room for the VALIDATE_NEGOTIATE_INFO response");
        }

        var info = Checked(
            () => ValidateNegotiateInfoRequest.Decode(ioctl.Input.Span), "malformed VALIDATE_NEGOTIATE_INFO");
        var sent = negotiated.Request;
        if (info.Capabilities != sent.Capabilities || info.Guid != sent.ClientGuid
            || info.SecurityMode != sent.SecurityMode || !info.Dialects.SequenceEqual(sent.Dialects))
        {
            throw new SmbDisconnectException("VALIDATE_NEGOTIATE_INFO mismatch");
        }

        return new ValidateNegotiateInfoResponse
        {
            Capabilities = negotiated.Capabilities,
            Guid = _options.ServerGuid,
            SecurityMode = negotiated.SecurityMode,
            Dialect = negotiated.Dialect,
        }.Encode();
    }

    /// <summary>
    /// FSCTL_QUERY_NETWORK_INTERFACE_INFO ([MS-SMB2] 3.3.5.15.11): the address the client reached, unless told
    /// otherwise.
    /// </summary>
    private byte[] GetNetworkInterfaces(IoctlRequest ioctl)
    {
        if (!Settled.Dialect.IsSmb3() || !_options.Multichannel)
        {
            throw new StatusException(NtStatus.InvalidDeviceRequest);
        }

        var interfaces = _state.NetworkInterfaces;
        if (interfaces.Count == 0)
        {
            var reached = _localEndPoint ?? throw new StatusException(NtStatus.InvalidDeviceRequest);
            interfaces =
            [
                new NetworkInterfaceInfo
                {
                    InterfaceIndex = 1,
                    Capability = InterfaceCapability.RssCapable,
                    LinkSpeed = 10_000_000_000,
                    Address = reached.Address.IsIPv4MappedToIPv6
                        ? new IPEndPoint(reached.Address.MapToIPv4(), reached.Port)
                        : reached,
                },
            ];
        }

        var output = NetworkInterfaceInfo.EncodeList(interfaces);
        return (uint)output.Length <= ioctl.MaxOutputResponse
            ? output
            : throw new StatusException(NtStatus.BufferTooSmall);
    }

    /// <summary>
    /// FSCTL_DFS_GET_REFERRALS ([MS-DFSC] 3.2.5.5): a link referral for the paths under a link, else a root referral to
    /// the share itself; and those of a domain controller when the path names its domain.
    /// </summary>
    private byte[] GetReferrals(IoctlRequest ioctl)
    {
        DfsReferralRequest input;
        try
        {
            input = DfsReferralRequest.Decode(ioctl.Input.Span);
        }
        catch (WireFormatException)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        if (input.MaxReferralLevel < 3)
        {
            throw new StatusException(NtStatus.NotSupported);
        }

        var version = Math.Min(input.MaxReferralLevel, DfsReferralRequest.HighestReferralLevel);
        var components = input.RequestFileName.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        var response = Referrals.OfDomain(_options.DfsDomain, components, version)
            ?? Referrals.OfShare(_options, components, version)
            ?? throw new StatusException(NtStatus.NotFound);

        // [MS-DFSC] 3.2.5.1: as many whole entries as fit, one at least.
        while (true)
        {
            var output = response.Encode();
            if ((uint)output.Length <= ioctl.MaxOutputResponse)
            {
                return output;
            }

            if (response.Referrals.Count <= 1)
            {
                throw new StatusException(NtStatus.BufferOverflow);
            }

            response = response with { Referrals = [.. response.Referrals.SkipLast(1)] };
        }
    }

    /// <summary>
    /// Whether a range goes beyond what a file can hold: offsets are signed ([MS-FSA] 2.1.5.3, 2.1.5.4).
    /// </summary>
    private static bool IsPastLargestFile(ulong offset, uint length) => offset > long.MaxValue - (ulong)length;
}
