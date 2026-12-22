using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>Directory listings, and the information of files and volumes.</summary>
internal sealed partial class ServerConnection
{
    /// <summary>The capacity reported for every share, in allocation units.</summary>
    private const ulong TotalUnits = 1 << 28;

    private const ulong AvailableUnits = 1 << 27;

    private const uint SectorSize = 512;

    private const uint VolumeSerialNumber = 0x1BAD_5EED;

    /// <summary><c>FILE_CASE_SENSITIVE_SEARCH | FILE_CASE_PRESERVED_NAMES | FILE_UNICODE_ON_DISK</c>.</summary>
    private const uint FileSystemAttributes = 0x0000_000F;

    private static Reply QueryDirectory(in Request request, QueryDirectoryRequest query)
    {
        if (!DirectoryEntry.Supports(query.FileInformationClass))
        {
            throw new StatusException(NtStatus.InvalidInfoClass);
        }

        var open = FindOpen(request, query.FileId);
        if (open is not { IsDirectory: true, File: { } file })
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        if ((open.Access & AccessMask.FileListDirectory) == 0)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        // [MS-FSA] 2.1.5.6.3: the pattern stays that of the first request, but for a restart with another one.
        var first = open.Search is null;
        var search = open.Search;
        if (search is null || (query.Flags & (QueryDirectoryFlags.RestartScans | QueryDirectoryFlags.Reopen)) != 0)
        {
            var pattern = query.Pattern.Length != 0 ? query.Pattern : search?.Pattern ?? "*";
            if (pattern.AsSpan().ContainsAny("\\/:|") || pattern.Any(char.IsControl))
            {
                throw new StatusException(NtStatus.ObjectNameInvalid);
            }

            search = new Search(pattern, List(file.Path, open.Relative, pattern));
            open.Search = search;
        }

        var remaining = search.Entries.Count - search.Position;
        if (remaining == 0)
        {
            throw new StatusException(first ? NtStatus.NoSuchFile : NtStatus.NoMoreFiles);
        }

        if ((query.Flags & QueryDirectoryFlags.ReturnSingleEntry) != 0)
        {
            remaining = 1;
        }

        var (buffer, count) = DirectoryEntry.EncodeList(
            query.FileInformationClass,
            search.Entries.GetRange(search.Position, remaining),
            (int)Math.Min(query.OutputBufferLength, int.MaxValue));
        if (count == 0)
        {
            throw new StatusException(NtStatus.InfoLengthMismatch);
        }

        search.Position += count;
        return new Reply(new QueryDirectoryResponse { Buffer = buffer });
    }

    private static List<DirectoryEntry> List(string path, string relative, string pattern)
    {
        var own = FileMetadata.Get(path);
        var entries = new List<DirectoryEntry>();
        foreach (var dot in (ReadOnlySpan<string>)[".", ".."])
        {
            if (FileSystem.Matches(pattern, dot))
            {
                entries.Add(own.Entry(dot, relative));
            }
        }

        var children = new List<DirectoryEntry>();
        foreach (var info in new DirectoryInfo(path).EnumerateFileSystemInfos(
            "*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false }))
        {
            if (!FileSystem.Matches(pattern, info.Name))
            {
                continue;
            }

            try
            {
                children.Add(FileMetadata.Of(info).Entry(
                    info.Name, relative.Length == 0 ? info.Name : $@"{relative}\{info.Name}"));
            }
            catch (Exception e) when (FileSystem.IsFailure(e))
            {
                // It went in the meantime.
            }
        }

        children.Sort((left, right) => string.CompareOrdinal(left.FileName, right.FileName));
        entries.AddRange(children);
        return entries;
    }

    private Reply QueryInfo(in Request request, QueryInfoRequest query)
    {
        var open = FindOpen(request, query.FileId);
        if (open.File is not { } file)
        {
            // A named pipe has no information here.
            throw new StatusException(NtStatus.ObjectNameNotFound);
        }

        var metadata = FileMetadata.Get(file.Path);
        return query.InfoType switch
        {
            InfoType.Security => QuerySecurity(query, open, file),
            InfoType.File => QueryFileInfo(query, open, metadata, open.DeleteOnClose || file.DeletePending),
            InfoType.Filesystem => QueryVolumeInfo(query, request.Tree.Share?.Name ?? ""),
            _ => throw new StatusException(NtStatus.NotSupported),
        };
    }

    /// <summary>[MS-SMB2] 3.3.5.20.3.</summary>
    private Reply QuerySecurity(QueryInfoRequest query, Open open, ServerFile file)
    {
        var parts = (SecurityInformation)query.AdditionalInformation;
        var needed = (parts.HasFlag(SecurityInformation.Sacl) ? AccessMask.AccessSystemSecurity : 0)
            | ((parts & ~SecurityInformation.Sacl) != 0 ? AccessMask.ReadControl : 0);
        if ((open.Access & needed) != needed)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        var descriptor = _state.SecurityOf(file.Path).Encode(parts);
        if ((uint)descriptor.Length <= query.OutputBufferLength)
        {
            return new Reply(new QueryInfoResponse { Buffer = descriptor });
        }

        // Never a part of it: the client learns the size it takes, in an error context with 3.1.1.
        var isContext = Settled.Dialect == Dialect.Smb311;
        var error = new WireWriter();
        if (isContext)
        {
            error.WriteUInt32LittleEndian(sizeof(uint));
            error.WriteUInt32LittleEndian(0);
        }

        error.WriteUInt32LittleEndian((uint)descriptor.Length);
        return new Reply(
            NtStatus.BufferTooSmall,
            new ErrorResponse { ErrorContextCount = (byte)(isContext ? 1 : 0), ErrorData = error.WrittenMemory });
    }

    /// <summary>[MS-SMB2] 3.3.5.21.3.</summary>
    private Reply SetSecurity(SetInfoRequest set, Open open, ServerFile file)
    {
        var parts = (SecurityInformation)set.AdditionalInformation;

        // Windows looks at the descriptor before the access.
        var descriptor = SecurityDescriptor.Decode(set.Buffer.Span) is { } given
            ? _state.SecurityOf(file.Path).With(parts, given)
            : null;
        if (descriptor is null)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        const SecurityInformation Ownership =
            SecurityInformation.Owner | SecurityInformation.Group | SecurityInformation.Label;
        var needed = (parts.HasFlag(SecurityInformation.Sacl) ? AccessMask.AccessSystemSecurity : 0)
            | (parts.HasFlag(SecurityInformation.Dacl) ? AccessMask.WriteDac : 0)
            | ((parts & Ownership) != 0 ? AccessMask.WriteOwner : 0);
        if ((open.Access & needed) != needed)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        _state.SetSecurity(file.Path, descriptor);
        _state.BreakParent(file.Path, open.Requester);
        _state.Record(CompletionFilter.Security, (file.Path, FileAction.Modified));
        return new Reply(new SetInfoResponse());
    }

    private static Reply QueryFileInfo(
        QueryInfoRequest query, Open open, FileMetadata metadata, bool deletePending)
    {
        var infoClass = (FileInformationClass)query.FileInfoClass;

        // [MS-SMB2] 3.3.5.20.1.
        if (infoClass is FileInformationClass.Basic or FileInformationClass.All or FileInformationClass.NetworkOpen
            or FileInformationClass.AttributeTag && (open.Access & AccessMask.FileReadAttributes) == 0)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        var writer = new WireWriter();
        var name = "\\" + open.Relative;
        int? variableFrom = null;
        switch (infoClass)
        {
            case FileInformationClass.Basic:
                metadata.Basic().Encode(writer);
                break;
            case FileInformationClass.Standard:
                metadata.Standard(deletePending).Encode(writer);
                break;
            case FileInformationClass.Internal:
                writer.WriteUInt64LittleEndian(FileMetadata.FileIdOf(open.Relative));
                break;
            case FileInformationClass.Ea or FileInformationClass.Mode or FileInformationClass.Alignment:
                writer.WriteUInt32LittleEndian(0);
                break;
            case FileInformationClass.Access:
                writer.WriteUInt32LittleEndian((uint)open.Access);
                break;
            case FileInformationClass.Position:
                writer.WriteUInt64LittleEndian(0);
                break;
            case FileInformationClass.NetworkOpen:
                metadata.NetworkOpen().Encode(writer);
                break;
            case FileInformationClass.AttributeTag:
                writer.WriteUInt32LittleEndian((uint)metadata.Attributes);
                writer.WriteUInt32LittleEndian(0);
                break;
            case FileInformationClass.Name:
                writer.WriteUInt32LittleEndian((uint)name.Length * 2);
                writer.WriteBytes(Utf16.GetBytes(name));
                variableFrom = 4;
                break;
            case FileInformationClass.All:
                new FileAllInformation
                {
                    Basic = metadata.Basic(),
                    Standard = metadata.Standard(deletePending),
                    IndexNumber = FileMetadata.FileIdOf(open.Relative),
                    AccessFlags = open.Access,
                    Name = name,
                }.Encode(writer);
                variableFrom = 100;
                break;
            default:
                throw new StatusException(NtStatus.InvalidInfoClass);
        }

        return InfoReply(writer, variableFrom, query.OutputBufferLength);
    }

    private static Reply QueryVolumeInfo(QueryInfoRequest query, string label)
    {
        const uint SectorsPerUnit = FileSystem.ClusterSize / SectorSize;
        var writer = new WireWriter();
        int? variableFrom = null;
        switch ((FsInformationClass)query.FileInfoClass)
        {
            case FsInformationClass.Volume:
                new FileFsVolumeInformation
                {
                    VolumeSerialNumber = VolumeSerialNumber,
                    VolumeLabel = label,
                }.Encode(writer);
                variableFrom = 24;
                break;
            case FsInformationClass.Size:
                new FileFsSizeInformation
                {
                    TotalAllocationUnits = TotalUnits,
                    AvailableAllocationUnits = AvailableUnits,
                    SectorsPerAllocationUnit = SectorsPerUnit,
                    BytesPerSector = SectorSize,
                }.Encode(writer);
                break;
            case FsInformationClass.FullSize:
                new FileFsFullSizeInformation
                {
                    TotalAllocationUnits = TotalUnits,
                    CallerAvailableAllocationUnits = AvailableUnits,
                    ActualAvailableAllocationUnits = AvailableUnits,
                    SectorsPerAllocationUnit = SectorsPerUnit,
                    BytesPerSector = SectorSize,
                }.Encode(writer);
                break;
            case FsInformationClass.Attribute:
                new FileFsAttributeInformation
                {
                    FileSystemAttributes = FileSystemAttributes,
                    MaximumComponentNameLength = 255,
                    FileSystemName = "NTFS",
                }.Encode(writer);
                variableFrom = 12;
                break;
            case FsInformationClass.Device:
                // FILE_DEVICE_DISK, without characteristics.
                writer.WriteUInt32LittleEndian(7);
                writer.WriteUInt32LittleEndian(0);
                break;
            default:
                throw new StatusException(NtStatus.InvalidInfoClass);
        }

        return InfoReply(writer, variableFrom, query.OutputBufferLength);
    }

    /// <summary>
    /// The information of a class of variable size is cut with <c>STATUS_BUFFER_OVERFLOW</c> when it does not fit, but
    /// not before <paramref name="variableFrom"/>; one of fixed size (null) fails.
    /// </summary>
    private static Reply InfoReply(WireWriter writer, int? variableFrom, uint max)
    {
        var buffer = writer.WrittenMemory;
        if ((uint)buffer.Length <= max)
        {
            return new Reply(new QueryInfoResponse { Buffer = buffer });
        }

        return variableFrom is { } minimum && max >= minimum
            ? new Reply(NtStatus.BufferOverflow, new QueryInfoResponse { Buffer = buffer[..(int)max] })
            : throw new StatusException(NtStatus.InfoLengthMismatch);
    }

    private Reply SetInfo(in Request request, SetInfoRequest set)
    {
        if (request.Tree.Share is not { } share)
        {
            throw new StatusException(NtStatus.InvalidHandle);
        }

        if (share.ReadOnly)
        {
            throw new StatusException(NtStatus.AccessDenied);
        }

        if (set.InfoType is not (InfoType.File or InfoType.Security))
        {
            throw new StatusException(NtStatus.NotSupported);
        }

        var open = FindOpen(request, set.FileId);
        var file = open.File ?? throw new StatusException(NtStatus.InvalidParameter);
        if (set.InfoType == InfoType.Security)
        {
            return SetSecurity(set, open, file);
        }

        void Need(AccessMask access)
        {
            if ((open.Access & access) == 0)
            {
                throw new StatusException(NtStatus.AccessDenied);
            }
        }

        var reader = new WireReader(set.Buffer.Span);
        try
        {
            switch ((FileInformationClass)set.FileInfoClass)
            {
                case FileInformationClass.Basic:
                    Need(AccessMask.FileWriteAttributes);
                    var changed = SetBasic(open, file.Path, FileBasicInformation.Decode(ref reader));
                    if (changed != 0)
                    {
                        _state.BreakParent(file.Path, open.Requester);
                        _state.Record(changed, (file.Path, FileAction.Modified));
                    }

                    break;
                case FileInformationClass.EndOfFile:
                    var size = reader.ReadUInt64LittleEndian();
                    Need(AccessMask.FileWriteData);
                    Resize(open, file, size, onlyShrinks: false);
                    break;
                case FileInformationClass.Allocation:
                    // One smaller than the file cuts it ([MS-FSA] 2.1.5.15.1), at the end of an allocation unit.
                    var allocation = reader.ReadUInt64LittleEndian();
                    Need(AccessMask.FileWriteData);
                    Resize(open, file, allocation, onlyShrinks: true);
                    break;
                case FileInformationClass.Disposition:
                    var delete = reader.ReadByte() != 0;
                    Need(AccessMask.Delete);
                    SetDisposition(open, file, delete);
                    break;
                case FileInformationClass.DispositionEx:
                    var deletes = (reader.ReadUInt32LittleEndian() & 1) != 0;
                    Need(AccessMask.Delete);
                    SetDisposition(open, file, deletes);
                    break;
                case FileInformationClass.Position or FileInformationClass.Mode:
                    break;
                case FileInformationClass.Rename:
                    Need(AccessMask.Delete);
                    Rename(open, file, share, FileRenameInformation.Decode(ref reader));
                    break;
                default:
                    throw new StatusException(NtStatus.InvalidInfoClass);
            }
        }
        catch (WireFormatException)
        {
            throw new StatusException(NtStatus.InfoLengthMismatch);
        }

        return new Reply(new SetInfoResponse());
    }

    /// <summary>
    /// Changes the attributes and times of a file or directory ([MS-FSA] 2.1.5.15.2); returns what changed.
    /// </summary>
    private static CompletionFilter SetBasic(Open open, string path, FileBasicInformation info)
    {
        // Zero leaves a time as it is; -1 and -2 stop and resume its automatic updates, which is not emulated.
        static DateTime? TimeOf(FileTime time) => (long)time.Value switch
        {
            >= -2 and <= 0 => null,
            < -2 => throw new StatusException(NtStatus.InvalidParameter),
            _ => time.ToDateTimeOffset()?.UtcDateTime ?? throw new StatusException(NtStatus.InvalidParameter),
        };

        var created = TimeOf(info.CreationTime);
        var accessed = TimeOf(info.LastAccessTime);
        var written = TimeOf(info.LastWriteTime);
        TimeOf(info.ChangeTime);
        var wrong = open.IsDirectory ? FileAttributes.Temporary : FileAttributes.Directory;
        if ((info.FileAttributes & wrong) != 0)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        FileSystemInfo target = open.IsDirectory ? new DirectoryInfo(path) : new FileInfo(path);
        CompletionFilter changed = 0;

        // Only Windows lets the creation time be changed.
        if (created is { } creation && OperatingSystem.IsWindows())
        {
            target.CreationTimeUtc = creation;
            changed |= CompletionFilter.Creation;
        }

        if (accessed is { } access)
        {
            target.LastAccessTimeUtc = access;
            changed |= CompletionFilter.LastAccess;
        }

        if (written is { } write)
        {
            target.LastWriteTimeUtc = write;
            changed |= CompletionFilter.LastWrite;
        }

        // Zero leaves the attributes as they are.
        var readOnly = (info.FileAttributes & FileAttributes.ReadOnly) != 0;
        if (info.FileAttributes != 0 && !open.IsDirectory && FileMetadata.Get(path).IsReadOnly != readOnly)
        {
            FileSystem.SetReadOnly(path, readOnly);
            changed |= CompletionFilter.Attributes;
        }

        return changed;
    }

    /// <summary>Changes the end of a file; with <paramref name="onlyShrinks"/>, to an allocation size.</summary>
    private void Resize(Open open, ServerFile file, ulong size, bool onlyShrinks)
    {
        if (open.Handle is not { } handle || size > long.MaxValue - FileSystem.ClusterSize)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        if (onlyShrinks)
        {
            size = (size + FileSystem.ClusterSize - 1) / FileSystem.ClusterSize * FileSystem.ClusterSize;
            if (size >= (ulong)RandomAccess.GetLength(handle))
            {
                return;
            }
        }

        RandomAccess.SetLength(handle, (long)size);
        file.BreakReads(open.Requester, open);
        _state.BreakParent(file.Path, open.Requester);
        _state.CloseLostDurable(file);
        _state.Record(CompletionFilter.Size, (file.Path, FileAction.Modified));
    }

    private void SetDisposition(Open open, ServerFile file, bool delete)
    {
        if (delete)
        {
            if (open.IsDirectory)
            {
                CheckDeletable(file.Path, open.Relative);
            }
            else if (FileMetadata.Find(file.Path)?.IsReadOnly == true)
            {
                throw new StatusException(NtStatus.CannotDelete);
            }

            // [MS-FSA] 2.1.4.12: the others may keep the file open only to use it again.
            if (open.IsTracked)
            {
                file.BreakHandles(open.Requester, _options.OplockBreakTimeout);
                _state.CloseLostDurable(file);
            }
        }

        open.DeleteOnClose = !file.TrySetDeletePending(delete) && delete;
        if (delete && open.IsDirectory)
        {
            _state.MarkDeleted(file);
        }
    }

    private void Rename(Open open, ServerFile file, SmbShare share, FileRenameInformation info)
    {
        static void Deny(bool denied)
        {
            if (denied)
            {
                throw new StatusException(NtStatus.AccessDenied);
            }
        }

        if (info.RootDirectory != 0)
        {
            throw new StatusException(NtStatus.InvalidParameter);
        }

        var (target, relative) = FileSystem.Resolve(share.Path, info.FileName);
        var source = file.Path;
        Deny(relative.Length == 0 || open.Relative.Length == 0);

        // [MS-FSA] 2.1.5.15.12: its own name changes nothing.
        if (source == target)
        {
            return;
        }

        // Handles kept only to be used again go ([MS-FSA] 2.1.4.12); nothing waits for them here.
        void BreakHandles(ServerFile? other)
        {
            if (other is not null && open.IsTracked)
            {
                other.BreakHandles(open.Requester, _options.OplockBreakTimeout);
                _state.CloseLostDurable(other);
            }
        }

        var isSameFile = source.Equals(target, FileSystem.PathComparison);
        if (!isSameFile && FileMetadata.Find(target) is { } existing)
        {
            if (!info.ReplaceIfExists)
            {
                throw new StatusException(NtStatus.ObjectNameCollision);
            }

            Deny(existing.IsReadOnly);
            BreakHandles(_state.FindFile(target));

            // [MS-FSA] 2.1.5.15.11: nor does a file that is open go.
            Deny(existing.IsDirectory || _state.FindFile(target)?.IsOpen == true);
        }

        if (!Directory.Exists(Path.GetDirectoryName(target)))
        {
            throw new StatusException(NtStatus.ObjectPathNotFound);
        }

        BreakHandles(file);
        var replaced = isSameFile ? null : FileSystem.NameOnDisk(target);
        if (open.IsDirectory)
        {
            Directory.Move(source, target);
        }
        else
        {
            File.Move(source, target, overwrite: true);
        }

        _state.BreakParent(source, open.Requester);
        _state.BreakParent(target, open.Requester);
        RecordRename(open.IsDirectory, source, target, replaced);

        // The opens under the old path, of every session, follow the rename.
        _state.Renamed(source, target);
    }

    private void RecordRename(bool isDirectory, string source, string target, string? replaced)
    {
        var names = ServerState.NameFilter(isDirectory);
        if (replaced == target)
        {
            // The replaced file becomes the source, which goes.
            _state.Record(names, (source, FileAction.Removed));
            _state.Record(
                CompletionFilter.Attributes | CompletionFilter.Size | CompletionFilter.LastWrite
                | CompletionFilter.LastAccess | CompletionFilter.Creation | CompletionFilter.Security
                | CompletionFilter.Ea,
                (target, FileAction.Modified));
            return;
        }

        if (replaced is not null)
        {
            _state.Record(CompletionFilter.FileName, (replaced, FileAction.Removed));
        }

        // [MS-FSA] 2.1.5.15.12: a move to another directory is no rename to those who watch either.
        var moves = !string.Equals(
            Path.GetDirectoryName(source), Path.GetDirectoryName(target), FileSystem.PathComparison);
        _state.Record(
            names,
            (source, moves ? FileAction.Removed : FileAction.RenamedOldName),
            (target, moves ? FileAction.Added : FileAction.RenamedNewName));
    }
}
