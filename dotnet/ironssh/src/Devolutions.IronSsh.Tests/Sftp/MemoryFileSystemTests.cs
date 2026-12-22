using Devolutions.IronSsh.Sftp;
using Xunit;
using static Devolutions.IronSsh.Sftp.SftpOpenFlags;

namespace Devolutions.IronSsh.Tests.Sftp;

public class MemoryFileSystemTests
{
    private readonly MemoryFileSystem _files = new();

    /// <summary>Writes at a huge offset, or size changes past the capacity, fail instead of allocating.</summary>
    [Fact]
    public void CapacityLimitsGrowth()
    {
        // 1000 bytes of contents, and the names "/", "/f" and "/g".
        _files.Capacity = 1005;
        var file = Open("/f", Write | Create);
        Fails(SftpStatus.Failure, () => file.Write(0x0000_3238_0000_0000, "data"u8));
        Fails(SftpStatus.Failure, () => file.Write(ulong.MaxValue, "data"u8));
        file.Write(0, new byte[600]);
        var other = Open("/g", Write | Create);
        Fails(SftpStatus.Failure, () => other.Write(0, new byte[401]));
        other.Write(0, new byte[400]);
        // Overwriting within a file needs no room.
        file.Write(0, new byte[600]);
        Fails(SftpStatus.Failure, () => _files.SetAttributes("/f", new SftpAttributes { Size = 601 }));
        Fails(SftpStatus.Failure, () => _files.SetAttributes("/f", new SftpAttributes { Size = ulong.MaxValue }));
        _files.SetAttributes("/f", new SftpAttributes { Size = 100 });
        other.Write(400, new byte[500]);
    }

    /// <summary>
    /// Round 1 bugs: a hard link copied a file without counting it, and empty files, directories and links under long
    /// names were not counted at all, so either could fill memory past the capacity.
    /// </summary>
    [Fact]
    public void CapacityCountsLinksAndNames()
    {
        _files.Capacity = 1000;
        Open("/f", Write | Create).Write(0, new byte[600]);
        Fails(SftpStatus.Failure, () => _files.CreateHardLink("/f", "/copy"));
        var name = "/" + new string('n', 500);
        Fails(SftpStatus.Failure, () => _files.CreateDirectory(name, SftpAttributes.None));
        Fails(SftpStatus.Failure, () => Open(name, Write | Create));
        Fails(SftpStatus.Failure, () => _files.CreateSymbolicLink("/l", new string('t', 500)));
        _files.CreateSymbolicLink("/l", "/f");
    }

    /// <summary>
    /// Round 1 bugs: renaming <c>/</c> removed the root, and the file system with it; and a rename with overwrite
    /// replaced a directory by a file or a file by a directory.
    /// </summary>
    [Fact]
    public void RenameKeepsTheRootAndTheKinds()
    {
        Open("/file", Write | Create);
        _files.CreateDirectory("/dir", SftpAttributes.None);
        Fails(SftpStatus.Failure, () => _files.Rename("/", "/moved", true));
        Assert.IsType<MemoryNode.Directory>(_files.Find("/"));
        Fails(SftpStatus.Failure, () => _files.Rename("/file", "/dir", true));
        Fails(SftpStatus.Failure, () => _files.Rename("/dir", "/file", true));
        Fails(SftpStatus.Failure, () => _files.Rename("/dir", "/dir/below", true));
        Assert.IsType<MemoryNode.Directory>(_files.Find("/dir"));
        Assert.IsType<MemoryNode.File>(_files.Find("/file"));
        _files.CreateDirectory("/empty", SftpAttributes.None);
        _files.Rename("/dir", "/empty", true);
    }

    /// <summary>Round 11 bugs, found by comparing the Rust server with OpenSSH's.</summary>
    [Fact]
    public void SizesAndRenamesAsOpenSsh()
    {
        _files.AddFile("/a", "hello"u8);
        _files.CreateDirectory("/d", SftpAttributes.None);
        var empty = new SftpAttributes { Size = 0 };
        Fails(SftpStatus.PermissionDenied, () => Open("/a", Read).SetAttributes(empty));
        Assert.Equal(5UL, _files.GetAttributes("/a").Size);
        Fails(SftpStatus.Failure, () => _files.SetAttributes("/d", empty));
        Fails(SftpStatus.Failure, () => _files.Rename("/a", "/a", false));
        _files.Rename("/a", "/a", true);
        Fails(SftpStatus.NoSuchFile, () => _files.CreateDirectory("/a/b", SftpAttributes.None));
    }

    /// <summary>What a truncation removed does not come back when the file grows again.</summary>
    [Fact]
    public void AGrowingFileIsFilledWithZeros()
    {
        _files.AddFile("/a", "hello"u8);
        _files.SetAttributes("/a", new SftpAttributes { Size = 1 });
        _files.SetAttributes("/a", new SftpAttributes { Size = 3 });
        var file = Open("/a", Read | Write | Append);
        file.Write(0, "x"u8);
        _files.SetAttributes("/a", new SftpAttributes { Size = 9 });
        Assert.Equal("h\0\0x\0\0\0\0\0"u8.ToArray(), file.Read(0, 100));
    }

    private static void Fails(SftpStatus status, Action action) =>
        Assert.Equal(status, Assert.Throws<SftpException>(action).Status);

    private SftpFile Open(string path, SftpOpenFlags flags) => _files.Open(path, flags, SftpAttributes.None);
}
