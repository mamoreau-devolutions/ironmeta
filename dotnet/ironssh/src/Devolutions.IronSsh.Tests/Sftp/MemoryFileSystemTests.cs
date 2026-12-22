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

    /// <summary>
    /// Round 13 bug: renaming a directory gives every path under it another name, which was not counted: some thousand
    /// files moved below a name of 200 KB filled memory past the capacity.
    /// </summary>
    [Fact]
    public void CapacityCountsRenames()
    {
        _files.CreateDirectory("/d", SftpAttributes.None);
        for (var i = 0; i < 10; i++)
        {
            _files.AddFile($"/d/{i}", []);
        }

        _files.Capacity = 2000;
        Fails(SftpStatus.Failure, () => _files.Rename("/d", "/" + new string('n', 300), false));
        Assert.NotNull(_files.Find("/d/9"));

        // The names of the root, the directory and its files: what is replaced makes room, and so does a shorter name.
        _files.AddFile("/some-name", "x"u8);
        _files.AddFile("/replaced", new byte[100]);
        _files.Capacity = 1 + 2 + (10 * 4) + 10 + 1 + 9 + 100;
        _files.Rename("/d", "/e", false);
        Fails(SftpStatus.Failure, () => _files.Rename("/e", "/longer", false));
        _files.Rename("/some-name", "/replaced", true);
        _files.Rename("/replaced", "/a-longer-name", false);
        Assert.NotNull(_files.Find("/e/9"));
    }

    /// <summary>Round 13 bug: exclusive creation followed a dangling link and created its target.</summary>
    [Fact]
    public void ExclusiveCreationDoesNotFollowALink()
    {
        _files.CreateSymbolicLink("/l", "/target");
        Fails(SftpStatus.Failure, () => Open("/l", Write | Create | Exclusive));
        Assert.Null(_files.Find("/target"));
        Open("/l", Write | Create);
        Assert.IsType<MemoryNode.File>(_files.Find("/target"));
    }

    /// <summary>
    /// Round 13 bug: links that lead to each other opened as a file, and truncating replaced one with a file.
    /// </summary>
    [Fact]
    public void ALoopOfLinksLeadsNowhere()
    {
        _files.CreateSymbolicLink("/a", "b");
        _files.CreateSymbolicLink("/b", "a");
        foreach (var flags in (SftpOpenFlags[])[Read, Write | Truncate, Write | Create])
        {
            Fails(SftpStatus.Failure, () => Open("/a", flags));
        }

        Fails(SftpStatus.Failure, () => _files.GetAttributes("/a"));
        Fails(SftpStatus.Failure, () => _files.GetAttributes("/a/x"));
        Assert.Equal("b", _files.ReadLink("/a"));
        _files.RemoveFile("/a");
    }

    /// <summary>
    /// Round 13 bug: only a link at the end of a path was followed, so nothing was found through a link to a directory.
    /// </summary>
    [Fact]
    public void LinksToDirectoriesAreFollowed()
    {
        _files.CreateDirectory("/real", SftpAttributes.None);
        _files.CreateDirectory("/real/sub", SftpAttributes.None);
        _files.AddFile("/real/f", "data"u8);
        _files.CreateSymbolicLink("/link", "real/sub/..");
        Assert.Equal(4UL, _files.GetAttributes("/link/f").Size);
        Open("/link/new", Write | Create);
        _files.CreateDirectory("/link/d", SftpAttributes.None);
        _files.Rename("/link/f", "/link/d/g", false);
        _files.CreateSymbolicLink("/link/l", "d/g");
        Assert.Equal("d/g", _files.ReadLink("/link/l"));
        Assert.Equal(4UL, _files.GetAttributes("/link/l").Size);
        _files.CreateHardLink("/link/l", "/link/h");
        _files.RemoveFile("/link/d/g");
        _files.RemoveDirectory("/link/d");
        Assert.True(_files.GetLinkAttributes("/link").IsSymbolicLink);
        Assert.False(_files.GetLinkAttributes("/link/h").IsSymbolicLink);
        Assert.Equal(["h", "l", "new", "sub"], _files.OpenDirectory("/link").ReadEntries().Select(entry => entry.FileName));

        // A directory does not move below itself through a link either.
        Fails(SftpStatus.Failure, () => _files.Rename("/real", "/link/x", false));

        // A link that leads nowhere: what is below it does not exist.
        _files.CreateSymbolicLink("/gone", "/no/../real");
        Fails(SftpStatus.NoSuchFile, () => _files.GetAttributes("/gone/h"));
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
