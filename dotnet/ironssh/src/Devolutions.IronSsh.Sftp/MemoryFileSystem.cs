using System.Text;

namespace Devolutions.IronSsh.Sftp;

/// <summary>What a path of a <see cref="MemoryFileSystem"/> holds.</summary>
public abstract class MemoryNode
{
    private MemoryNode()
    {
    }

    public sealed class File : MemoryNode
    {
        private byte[] _buffer;
        private int _length;

        internal File(byte[] contents) => (_buffer, _length) = (contents, contents.Length);

        public ReadOnlySpan<byte> Contents => _buffer.AsSpan(0, _length);

        /// <summary>The first <paramref name="length"/> bytes, the file being extended with zeros as needed.</summary>
        internal Span<byte> Extend(int length)
        {
            if (length > _length)
            {
                SetLength(length);
            }

            return _buffer.AsSpan(0, length);
        }

        internal void SetLength(int length)
        {
            if (length > _buffer.Length)
            {
                Array.Resize(ref _buffer, (int)Math.Min(Math.Max(length, _buffer.Length * 2L), Array.MaxLength));
            }
            else if (length < _length)
            {
                // A truncated file gives its memory back, or it would be held without counting. The rest of the buffer
                // is thereby always zeros.
                Array.Resize(ref _buffer, length);
            }

            _length = length;
        }
    }

    public sealed class Directory : MemoryNode
    {
        internal static readonly Directory Instance = new();
    }

    public sealed class SymbolicLink : MemoryNode
    {
        internal SymbolicLink(string target) => Target = target;

        public string Target { get; }
    }
}

/// <summary>
/// Files in memory for tests: absolute paths with <c>/</c> separators, files, directories and symbolic links, with
/// short reads and small directory batches on demand to exercise clients. The working directory is <c>/</c>.
/// </summary>
public sealed class MemoryFileSystem : SftpFileSystem
{
    /// <summary>The default of <see cref="Capacity"/>: 256 MiB.</summary>
    public const long DefaultCapacity = 256L << 20;

    private const string Root = "/";

    /// <summary>The symbolic links followed in a path, as in Linux.</summary>
    private const int MaxLinks = 40;

    private readonly SortedDictionary<string, MemoryNode> _nodes =
        new(StringComparer.Ordinal) { [Root] = MemoryNode.Directory.Instance };

    /// <summary>
    /// The most bytes held: file contents, but also every path and link target, or a client could fill memory with
    /// empty files under long names. What goes past it fails, so a write at a large offset allocates nothing.
    /// </summary>
    public long Capacity { get; set; } = DefaultCapacity;

    /// <summary>The most bytes a read returns, to test how clients handle short reads.</summary>
    public int MaxRead { get; set; } = int.MaxValue;

    /// <summary>The most entries of a directory returned at a time.</summary>
    public int DirectoryBatch { get; set; } = 64;

    /// <summary>Every path and what it holds.</summary>
    public IReadOnlyDictionary<string, MemoryNode> Nodes => _nodes;

    /// <summary>What a path holds, not following a final symbolic link; null when it does not exist.</summary>
    public MemoryNode? Find(string path) => _nodes.GetValueOrDefault(Normalize(path));

    /// <summary>Adds or replaces a file; its directory must exist. <see cref="Capacity"/> does not apply.</summary>
    public void AddFile(string path, ReadOnlySpan<byte> contents)
    {
        path = Normalize(path);
        RequireDirectory(ParentOf(path));
        _nodes[path] = new MemoryNode.File(contents.ToArray());
    }

    public override SftpFile Open(string path, SftpOpenFlags flags, SftpAttributes attributes)
    {
        // What must not exist yet is not looked for behind a link.
        var isExclusive = flags.HasFlag(SftpOpenFlags.Create | SftpOpenFlags.Exclusive);
        path = isExclusive ? ResolveLink(path) : Resolve(path);
        switch (_nodes.GetValueOrDefault(path))
        {
            case MemoryNode.Directory:
            case not null when isExclusive:
                throw new SftpException(SftpStatus.Failure);
            case not null when !flags.HasFlag(SftpOpenFlags.Truncate):
                break;
            case null when !flags.HasFlag(SftpOpenFlags.Create):
                throw new SftpException(SftpStatus.NoSuchFile);
            case null:
                RequireDirectory(ParentOf(path));
                RequireRoom(LengthOf(path));
                goto default;
            default:
                _nodes[path] = new MemoryNode.File([]);
                break;
        }

        return new OpenFile(this, path, flags);
    }

    public override SftpDirectory OpenDirectory(string path)
    {
        path = Resolve(path);
        RequireDirectory(path);
        var prefix = PrefixOf(path);
        return new OpenDirectoryListing(this, [.. _nodes
            .Where(node => IsBelow(node.Key, prefix) && node.Key.IndexOf('/', prefix.Length) < 0)
            .Select(node => (Name: node.Key[prefix.Length..], Node: node.Value))
            .Select(entry => new SftpName(
                entry.Name,
                $"{(entry.Node is MemoryNode.Directory ? 'd' : '-')} {SftpPath.ToDisplay(entry.Name)}",
                AttributesOf(entry.Node)))]);
    }

    public override SftpAttributes GetAttributes(string path) => AttributesOf(Require(Resolve(path)));

    public override SftpAttributes GetLinkAttributes(string path) => AttributesOf(Require(ResolveLink(path)));

    /// <summary>Only the size of a file is applied; other attributes are accepted and ignored.</summary>
    public override void SetAttributes(string path, SftpAttributes attributes) =>
        SetSize(Require(Resolve(path)), attributes);

    private void SetSize(MemoryNode node, SftpAttributes attributes)
    {
        if (attributes.Size is not { } size)
        {
            return;
        }

        if (node is not MemoryNode.File file || size > (ulong)Array.MaxLength)
        {
            throw new SftpException(SftpStatus.Failure);
        }

        RequireGrowth(file, (long)size);
        file.SetLength((int)size);
    }

    public override void RemoveFile(string path)
    {
        path = ResolveLink(path);
        if (Require(path) is MemoryNode.Directory)
        {
            throw new SftpException(SftpStatus.Failure);
        }

        _nodes.Remove(path);
    }

    public override void CreateDirectory(string path, SftpAttributes attributes)
    {
        path = ResolveLink(path);
        RequireAbsent(path);
        RequireRoom(LengthOf(path));
        _nodes[path] = MemoryNode.Directory.Instance;
    }

    public override void RemoveDirectory(string path)
    {
        path = ResolveLink(path);
        if (Require(path) is not MemoryNode.Directory || path == Root || HasChildren(path))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        _nodes.Remove(path);
    }

    public override string GetRealPath(string path) => Normalize(path);

    public override void Rename(string from, string to, bool overwrite)
    {
        (from, to) = (ResolveLink(from), ResolveLink(to));
        var source = Require(from);
        var target = _nodes.GetValueOrDefault(to);
        if (target is not null && !overwrite)
        {
            throw new SftpException(SftpStatus.Failure);
        }

        if (from == to)
        {
            return;
        }

        // The root cannot move: it would take every node with it. And as in rename(2), a directory replaces only an
        // empty directory, and anything else only what is not a directory.
        if (from == Root
            || to == Root
            || (target is not null && target is MemoryNode.Directory != source is MemoryNode.Directory)
            || (target is MemoryNode.Directory && HasChildren(to)))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        RequireDirectory(ParentOf(to));
        var prefix = PrefixOf(from);
        if (to.StartsWith(prefix, StringComparison.Ordinal))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        // A directory moves with everything under it. Every path gets longer or shorter by as much; what is replaced goes.
        var moved = _nodes.Keys.Where(path => path == from || IsBelow(path, prefix)).ToArray();
        var longer = moved.Length * (LengthOf(to) - LengthOf(from));
        var replaced = target is null ? 0 : LengthOf(to) + SizeOf(target);
        if (longer > replaced)
        {
            RequireRoom(longer - replaced);
        }

        foreach (var path in moved)
        {
            _nodes.Remove(path, out var node);
            _nodes[to + path[from.Length..]] = node!;
        }
    }

    public override string ReadLink(string path) =>
        Require(ResolveLink(path)) is MemoryNode.SymbolicLink link
            ? link.Target
            : throw new SftpException(SftpStatus.Failure);

    public override void CreateSymbolicLink(string link, string target)
    {
        link = ResolveLink(link);
        RequireAbsent(link);
        RequireRoom(LengthOf(link) + LengthOf(target));
        _nodes[link] = new MemoryNode.SymbolicLink(target);
    }

    /// <summary>Files are values here: the new name gets a copy, which counts against <see cref="Capacity"/>.</summary>
    public override void CreateHardLink(string existing, string link)
    {
        link = ResolveLink(link);
        if (_nodes.GetValueOrDefault(Resolve(existing)) is not MemoryNode.File file)
        {
            throw new SftpException(SftpStatus.Failure);
        }

        RequireAbsent(link);
        RequireRoom(LengthOf(link) + file.Contents.Length);
        _nodes[link] = new MemoryNode.File(file.Contents.ToArray());
    }

    /// <summary>
    /// Made-up statistics: blocks of 4 KiB, as many used as the files need, out of a file system of 1 GiB.
    /// </summary>
    public override SftpStatVfs GetStatistics(string path)
    {
        Require(Resolve(path));
        return GetStatistics();
    }

    /// <summary><c>/home/user</c>, or <c>/home/</c> and the user named, whether it exists or not.</summary>
    public override string GetHomeDirectory(string user) =>
        user.Contains('/')
            ? throw new SftpException(SftpStatus.Failure)
            : $"/home/{(user.Length == 0 ? "user" : user)}";

    public override bool Serves(string extension) => true;

    private static SftpAttributes AttributesOf(MemoryNode node) => node switch
    {
        MemoryNode.File file => new SftpAttributes
        {
            Size = (ulong)file.Contents.Length,
            Permissions = SftpAttributes.RegularType | 0x1A4, // 0644
        },
        MemoryNode.SymbolicLink link => new SftpAttributes
        {
            Size = (ulong)LengthOf(link.Target),
            Permissions = SftpAttributes.LinkType | 0x1FF, // 0777
        },
        _ => new SftpAttributes { Size = 0, Permissions = SftpAttributes.DirectoryType | 0x1ED }, // 0755
    };

    /// <summary>The path made absolute, without <c>.</c> and <c>..</c>, which stops at the root.</summary>
    private static string Normalize(string path)
    {
        var parts = new List<string>();
        foreach (var part in path.Split('/'))
        {
            if (part == "..")
            {
                if (parts.Count > 0)
                {
                    parts.RemoveAt(parts.Count - 1);
                }
            }
            else if (part is not ("" or "."))
            {
                parts.Add(part);
            }
        }

        return Root + string.Join('/', parts);
    }

    private static string ParentOf(string path) => path.LastIndexOf('/') is > 0 and var slash ? path[..slash] : Root;

    private static string PrefixOf(string directory) => directory == Root ? Root : directory + '/';

    private static bool IsBelow(string path, string prefix) =>
        path.Length > prefix.Length && path.StartsWith(prefix, StringComparison.Ordinal);

    private static long LengthOf(string path) => SftpPath.GetBytes(path).Length;

    private static long SizeOf(MemoryNode node) => node switch
    {
        MemoryNode.File file => file.Contents.Length,
        MemoryNode.SymbolicLink link => LengthOf(link.Target),
        _ => 0,
    };

    private MemoryNode Require(string path) =>
        _nodes.GetValueOrDefault(path) ?? throw new SftpException(SftpStatus.NoSuchFile);

    private void RequireDirectory(string path)
    {
        // Nothing exists below a file, as OpenSSH answers.
        if (_nodes.GetValueOrDefault(path) is not MemoryNode.Directory)
        {
            throw new SftpException(SftpStatus.NoSuchFile);
        }
    }

    /// <summary>Fails unless <paramref name="path"/> can be created: it does not exist, and its directory
    /// does.</summary>
    private void RequireAbsent(string path)
    {
        if (_nodes.ContainsKey(path))
        {
            throw new SftpException(SftpStatus.Failure);
        }

        RequireDirectory(ParentOf(path));
    }

    /// <summary>Fails unless there is room for <paramref name="cost"/> more bytes.</summary>
    private void RequireRoom(long cost)
    {
        if (_nodes.Sum(node => LengthOf(node.Key) + SizeOf(node.Value)) + cost > Capacity)
        {
            throw new SftpException(SftpStatus.Failure);
        }
    }

    private void RequireGrowth(MemoryNode.File file, long length)
    {
        if (length > file.Contents.Length)
        {
            RequireRoom(length - file.Contents.Length);
        }
    }

    /// <summary>The path normalized, with every symbolic link in it followed.</summary>
    private string Resolve(string path) => Follow(path, followsLast: true);

    /// <summary>
    /// The path normalized, with the symbolic links before its last name followed, for an operation on that name.
    /// </summary>
    private string ResolveLink(string path) => Follow(path, followsLast: false);

    private string Follow(string path, bool followsLast)
    {
        // What is left to follow; only targets of links have some `..` left.
        var left = new Stack<string>(NamesOf(Normalize(path)).Reverse());
        var current = Root;
        var links = 0;
        while (left.TryPop(out var name))
        {
            if (name == "..")
            {
                current = ParentOf(current);
                continue;
            }

            var next = PrefixOf(current) + name;
            switch (_nodes.GetValueOrDefault(next))
            {
                case MemoryNode.SymbolicLink link when followsLast || left.Count != 0:
                    if (++links > MaxLinks)
                    {
                        throw new SftpException(SftpStatus.Failure);
                    }

                    current = link.Target.StartsWith('/') ? Root : current;
                    foreach (var part in NamesOf(link.Target).Reverse())
                    {
                        left.Push(part);
                    }

                    break;
                case null:
                    // Nothing is below what does not exist.
                    return left.Contains("..")
                        ? throw new SftpException(SftpStatus.NoSuchFile)
                        : string.Join('/', [next, .. left]);
                default:
                    current = next;
                    break;
            }
        }

        return current;
    }

    private static IEnumerable<string> NamesOf(string path) => path.Split('/').Where(name => name is not ("" or "."));

    private bool HasChildren(string path)
    {
        var prefix = PrefixOf(path);
        return _nodes.Keys.Any(key => IsBelow(key, prefix));
    }

    private SftpStatVfs GetStatistics()
    {
        const ulong BlockSize = 4096;
        const ulong Blocks = (1UL << 30) / BlockSize;
        const ulong Files = 1UL << 20;
        var usedBlocks = (ulong)_nodes.Values.OfType<MemoryNode.File>()
            .Sum(file => (file.Contents.Length + (long)BlockSize - 1) / (long)BlockSize);
        var free = Blocks - Math.Min(usedBlocks, Blocks);
        var filesFree = Files - Math.Min((ulong)_nodes.Count, Files);
        return new SftpStatVfs
        {
            BlockSize = BlockSize,
            FragmentSize = BlockSize,
            Blocks = Blocks,
            BlocksFree = free,
            BlocksAvailable = free,
            Files = Files,
            FilesFree = filesFree,
            FilesAvailable = filesFree,
            MaxNameLength = 255,
        };
    }

    /// <summary>
    /// An open file stands for whatever its path holds: once it is renamed or removed, requests on it fail, or reach
    /// the file now there.
    /// </summary>
    private sealed class OpenFile(MemoryFileSystem fileSystem, string path, SftpOpenFlags flags) : SftpFile
    {
        private MemoryNode.File Node =>
            fileSystem._nodes.GetValueOrDefault(path) as MemoryNode.File ?? throw new SftpException(SftpStatus.Failure);

        public override byte[] Read(ulong offset, int length)
        {
            // Asking for neither reading nor writing is reading, as in OpenSSH.
            if (!flags.HasFlag(SftpOpenFlags.Read) && flags.HasFlag(SftpOpenFlags.Write))
            {
                throw new SftpException(SftpStatus.PermissionDenied);
            }

            var contents = Node.Contents;
            var start = (int)Math.Min(offset, (ulong)contents.Length);
            length = Math.Min(length, Math.Max(fileSystem.MaxRead, 1));
            return contents.Slice(start, Math.Min(length, contents.Length - start)).ToArray();
        }

        public override void Write(ulong offset, ReadOnlySpan<byte> data)
        {
            RequireWritable();
            var node = Node;
            var start = flags.HasFlag(SftpOpenFlags.Append) ? (ulong)node.Contents.Length : offset;
            if (start > (ulong)(Array.MaxLength - data.Length))
            {
                throw new SftpException(SftpStatus.Failure);
            }

            var end = (int)start + data.Length;
            fileSystem.RequireGrowth(node, end);
            data.CopyTo(node.Extend(end)[(int)start..]);
        }

        public override SftpAttributes GetAttributes() =>
            AttributesOf(fileSystem._nodes.GetValueOrDefault(path) ?? throw new SftpException(SftpStatus.Failure));

        public override void SetAttributes(SftpAttributes attributes)
        {
            if (attributes.Size is not null)
            {
                RequireWritable();
            }

            fileSystem.SetSize(
                fileSystem._nodes.GetValueOrDefault(path) ?? throw new SftpException(SftpStatus.NoSuchFile), attributes);
        }

        public override SftpStatVfs GetStatistics() => fileSystem.GetStatistics();

        private void RequireWritable()
        {
            if (!flags.HasFlag(SftpOpenFlags.Write))
            {
                throw new SftpException(SftpStatus.PermissionDenied);
            }
        }
    }

    private sealed class OpenDirectoryListing(MemoryFileSystem fileSystem, List<SftpName> entries) : SftpDirectory
    {
        private int _next;

        public override IReadOnlyList<SftpName> ReadEntries()
        {
            var batch = entries.GetRange(
                _next,
                Math.Min(entries.Count - _next, Math.Max(fileSystem.DirectoryBatch, 1)));
            _next += batch.Count;
            return batch;
        }
    }
}
