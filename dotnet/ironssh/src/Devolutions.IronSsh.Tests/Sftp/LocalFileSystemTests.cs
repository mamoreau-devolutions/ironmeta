using System.Diagnostics;
using Devolutions.IronSsh.Sftp;
using Xunit;
using static Devolutions.IronSsh.Sftp.SftpOpenFlags;

namespace Devolutions.IronSsh.Tests.Sftp;

public sealed class LocalFileSystemTests : IDisposable
{
    private readonly DirectoryInfo _scratch = Directory.CreateTempSubdirectory("ironssh-sftp-");
    private readonly string _root;
    private readonly string _outside;
    private readonly LocalFileSystem _files;

    public LocalFileSystemTests()
    {
        _root = _scratch.CreateSubdirectory("root").FullName;
        _outside = _scratch.CreateSubdirectory("outside").FullName;
        _files = new LocalFileSystem(_root);
    }

    public void Dispose() => _scratch.Delete(recursive: true);

    /// <summary>.NET would open the file named U+FFFD for each of these.</summary>
    [Fact]
    public void ANameThatIsNotUtf8()
    {
        File.WriteAllText(Path.Combine(_root, "\uFFFD"), "x");
        Fails(SftpStatus.NoSuchFile, () => _files.GetAttributes("/\uDCE9"));
        Fails(SftpStatus.NoSuchFile, () => _files.RemoveFile("/\uDCE9"));
        Fails(SftpStatus.NoSuchFile, () => _files.Rename("/\uFFFD", "/\uDCE9", false));
        Fails(SftpStatus.NoSuchFile, () => Open("/\uDCE9", Write | Create));
        Assert.Equal(1UL, _files.GetAttributes("/\uFFFD").Size);
    }

    [Fact]
    public void FilesDirectoriesAndTheRoot()
    {
        Directory.CreateDirectory(Path.Combine(_root, "sub"));
        var file = Open("/sub/a.txt", Write | Create | Truncate);
        file.Write(0, "hello world"u8);
        file.Write(6, "there"u8);
        file.Flush();
        file.Close();
        file = Open("sub/../sub/a.txt", Read);
        Assert.Equal("hello there"u8.ToArray(), file.Read(0, 100));
        Assert.Equal("the"u8.ToArray(), file.Read(6, 3));
        Assert.Empty(file.Read(100, 3));
        Assert.Equal(11UL, file.GetAttributes().Size);
        Assert.True(file.GetAttributes().IsRegularFile);
        file.Close();

        // `..` stops at the root: this is the root's `a.txt`, which does not exist.
        Fails(SftpStatus.NoSuchFile, () => _files.GetAttributes("/../../a.txt"));
        Assert.Equal("/sub/x", _files.GetRealPath("../sub/./x"));
        var listing = _files.OpenDirectory("/sub");
        var entries = listing.ReadEntries();
        Assert.Equal([".", "..", "a.txt"], entries.Select(entry => entry.FileName));
        Assert.StartsWith("drwx", entries[0].LongName);
        Assert.StartsWith("-rw", entries[2].LongName);
        Assert.EndsWith(" 1 owner group       11 a.txt", entries[2].LongName);
        Assert.Empty(listing.ReadEntries());

        _files.Rename("/sub/a.txt", "/b.txt", false);
        Open("/c.txt", Write | Create | Truncate).Close();
        Fails(SftpStatus.Failure, () => _files.Rename("/b.txt", "/c.txt", false));
        _files.Rename("/b.txt", "/c.txt", true);
        _files.SetAttributes("/c.txt", new SftpAttributes { Size = 4 });
        Assert.Equal(4UL, _files.GetAttributes("/c.txt").Size);
        Fails(SftpStatus.Failure, () => _files.CreateDirectory("/sub", SftpAttributes.None));
        Fails(SftpStatus.NoSuchFile, () => _files.CreateDirectory("/none/sub", SftpAttributes.None));
        _files.CreateDirectory("/d", SftpAttributes.None);
        _files.RemoveDirectory("/d");
        Fails(SftpStatus.NoSuchFile, () => _files.RemoveDirectory("/d"));
        Fails(SftpStatus.Failure, () => _files.RemoveFile("/sub"));
        _files.RemoveFile("/c.txt");
        Fails(SftpStatus.NoSuchFile, () => _files.RemoveFile("/c.txt"));
    }

    [Fact]
    public void TruncatingAndAppending()
    {
        File.WriteAllText(Path.Combine(_root, "f"), "contents");
        var file = Open("/f", Append);
        file.Write(0, "+"u8);
        Fails(SftpStatus.PermissionDenied, () => file.Read(0, 1));
        file.Close();
        Assert.Equal("contents+", File.ReadAllText(Path.Combine(_root, "f")));
        file = Open("/f", Write | Truncate);
        Assert.Equal(0UL, file.GetAttributes().Size);
        file.SetAttributes(new SftpAttributes { Size = 3, Times = (1_000_000, 2_000_000) });
        Assert.Equal((3UL, 2_000_000U), (file.GetAttributes().Size, file.GetAttributes().Times!.Value.Modified));
        // Sizes and offsets no file has.
        Fails(SftpStatus.Failure, () => file.SetAttributes(new SftpAttributes { Size = ulong.MaxValue }));
        Fails(SftpStatus.Failure, () => file.SetAttributes(new SftpAttributes { Size = long.MaxValue }));
        Fails(SftpStatus.Failure, () => file.Write(ulong.MaxValue, "x"u8));
        Fails(SftpStatus.Failure, () => file.Write(long.MaxValue, "x"u8));
        file.Close();
        file = Open("/f", Read);
        Fails(SftpStatus.Failure, () => file.Read(ulong.MaxValue, 1));
        Assert.Empty(file.Read(1UL << 40, 100));
        Fails(SftpStatus.PermissionDenied, () => file.SetAttributes(new SftpAttributes { Size = 0 }));
        file.Close();
    }

    [Fact]
    public void RenamedDirectories()
    {
        _files.CreateDirectory("/a", SftpAttributes.None);
        _files.CreateDirectory("/full", SftpAttributes.None);
        Open("/full/f", Write | Create).Close();
        _files.CreateDirectory("/empty", SftpAttributes.None);
        Fails(SftpStatus.Failure, () => _files.Rename("/a", "/empty", false));
        Fails(SftpStatus.Failure, () => _files.Rename("/a", "/full", true));
        Fails(SftpStatus.Failure, () => _files.Rename("/a", "/full/f", true));
        Fails(SftpStatus.Failure, () => _files.Rename("/full/f", "/a", true));
        Fails(SftpStatus.Failure, () => _files.Rename("/full", "/full/below", true));
        _files.CreateDirectory("/a/inside", SftpAttributes.None);
        Fails(SftpStatus.Failure, () => _files.Rename("/a", "/a/inside", true));
        _files.RemoveDirectory("/a/inside");
        Fails(SftpStatus.Failure, () => _files.Rename("/", "/a/root", true));
        Fails(SftpStatus.Failure, () => _files.Rename("/a", "/", true));
        Fails(SftpStatus.NoSuchFile, () => _files.Rename("/none", "/a", true));
        _files.Rename("/a", "/a", true);
        _files.Rename("/full", "/empty", true);
        Assert.Equal(0UL, _files.GetAttributes("/empty/f").Size);
        _files.Rename("/empty", "/EMPTY", true);
        Assert.Contains("EMPTY", _files.OpenDirectory("/").ReadEntries().Select(entry => entry.FileName));
    }

    [SkippableTheory]
    [InlineData("/C:/Windows/win.ini")]
    [InlineData("C:\\Windows\\win.ini")]
    [InlineData("/sub\\..\\..\\x")]
    [InlineData("/\\\\server\\share")]
    [InlineData("/f:stream")]
    [InlineData("/.../x")]
    [InlineData("/.. /x")]
    [InlineData("/NUL")]
    public void WindowsPathsStayUnderTheRoot(string path)
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        Fails(SftpStatus.PermissionDenied, () => _files.GetAttributes(path));
    }

    [Fact]
    public void NulIsRefused() => Fails(SftpStatus.PermissionDenied, () => _files.GetAttributes("/a\0b"));

    [SkippableFact]
    public void SymbolicLinksOutOfTheRootAreRefused()
    {
        File.WriteAllText(Path.Combine(_outside, "secret"), "x");
        File.WriteAllText(Path.Combine(_root, "inner"), "y");
        Link("escape", _outside);
        Link("relative-escape", Path.Combine("..", "outside"));
        Link("relative", "inner");
        Link("absolute", Path.Combine(_root, "inner"));
        Link("through", "escape");
        foreach (var path in (string[])
            ["/escape", "/escape/secret", "/escape/new", "/relative-escape/secret", "/through/secret"])
        {
            Fails(SftpStatus.PermissionDenied, () => _files.GetAttributes(path));
            Fails(SftpStatus.PermissionDenied, () => Open(path, Write | Create));
            Fails(SftpStatus.PermissionDenied, () => _files.CreateDirectory(path, SftpAttributes.None));
            Fails(SftpStatus.PermissionDenied, () => _files.RemoveDirectory(path));
            Fails(SftpStatus.PermissionDenied, () => _files.SetAttributes(path, new SftpAttributes { Size = 0 }));
        }

        Fails(SftpStatus.PermissionDenied, () => _files.OpenDirectory("/escape"));
        Fails(SftpStatus.PermissionDenied, () => _files.RemoveFile("/escape/secret"));
        Fails(SftpStatus.PermissionDenied, () => _files.Rename("/escape/secret", "/taken", true));
        Fails(SftpStatus.PermissionDenied, () => _files.Rename("/inner", "/escape/given", true));
        Fails(SftpStatus.PermissionDenied, () => _files.ReadLink("/escape"));
        Assert.Equal(["secret"], Directory.GetFiles(_outside).Select(Path.GetFileName));

        Assert.Equal(1UL, _files.GetAttributes("/relative").Size);
        Assert.Equal(1UL, _files.GetAttributes("/absolute").Size);
        Assert.Equal("inner", _files.ReadLink("/relative"));
        Assert.Equal("/inner", _files.ReadLink("/absolute"));
        Assert.True(_files.GetLinkAttributes("/relative").IsSymbolicLink);
        Assert.True(_files.GetLinkAttributes("/escape").IsSymbolicLink);
        Fails(SftpStatus.Failure, () => _files.ReadLink("/inner"));
        Assert.Equal(
            OperatingSystem.IsWindows() ? 0xA1A4U : 0xA1FFU,
            _files.GetLinkAttributes("/relative").Permissions);
        Fails(SftpStatus.OpUnsupported, () => _files.SetLinkAttributes("/relative", new SftpAttributes { Size = 0 }));
        Assert.Contains(
            _files.OpenDirectory("/").ReadEntries(),
            entry => entry is { FileName: "escape", Attributes.IsSymbolicLink: true } && entry.LongName[0] == 'l');
    }

    /// <summary>Junctions lead out as symbolic links do, and creating them needs no privilege.</summary>
    [SkippableFact]
    public void JunctionsOutOfTheRootAreRefused()
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        Directory.CreateDirectory(Path.Combine(_root, "d"));
        foreach (var (name, target) in ((string, string)[])[("out", _outside), ("in", Path.Combine(_root, "d"))])
        {
            var start = new ProcessStartInfo("cmd.exe") { CreateNoWindow = true, RedirectStandardOutput = true };
            foreach (var argument in (string[])["/c", "mklink", "/J", Path.Combine(_root, name), target])
            {
                start.ArgumentList.Add(argument);
            }

            using var process = Process.Start(start)!;
            process.StandardOutput.ReadToEnd();
            process.WaitForExit();
            Assert.Equal(0, process.ExitCode);
        }

        Fails(SftpStatus.PermissionDenied, () => _files.OpenDirectory("/out"));
        Fails(SftpStatus.PermissionDenied, () => Open("/out/new", Write | Create));
        Assert.True(_files.GetLinkAttributes("/out").IsSymbolicLink);
        Open("/in/new", Write | Create).Close();
        Assert.True(File.Exists(Path.Combine(_root, "d", "new")));
        // Removes the junction, not what it leads to.
        _files.RemoveDirectory("/in");
        Assert.True(File.Exists(Path.Combine(_root, "d", "new")));
        // .NET fails to delete a tree with a junction in it.
        Directory.Delete(Path.Combine(_root, "out"));
    }

    [SkippableFact]
    public void LinksWithinTheRoot()
    {
        Directory.CreateDirectory(Path.Combine(_root, "a", "b"));
        File.WriteAllText(Path.Combine(_root, "a", "f"), "1");
        File.WriteAllText(Path.Combine(_root, "f"), "22");
        Link("to-b", Path.Combine("a", "b"));
        // `..` is the parent of where the link before it leads: `a`, not the root.
        Link("up", Path.Combine("to-b", "..", "f"));
        Link("cycle", "cycle");
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(1UL, _files.GetAttributes("/up").Size);
        }

        Open("/to-b/new", Write | Create).Close();
        Assert.True(File.Exists(Path.Combine(_root, "a", "b", "new")));
        Fails(SftpStatus.PermissionDenied, () => _files.GetAttributes("/cycle"));
        Assert.True(_files.GetLinkAttributes("/cycle").IsSymbolicLink);
        // Links are moved and replaced themselves, not what they lead to.
        _files.Rename("/to-b", "/moved", false);
        Assert.Equal(1UL, (ulong)_files.OpenDirectory("/moved").ReadEntries().Count - 2);
        Link("other", "f");
        _files.Rename("/f", "/other", true);
        Assert.Equal(2UL, _files.GetLinkAttributes("/other").Size);
        Assert.True(_files.GetLinkAttributes("/other").IsRegularFile);
    }

    /// <summary>The root itself may be reached through a link, and links to its real path stay under it.</summary>
    [SkippableFact]
    public void ARootThroughALink()
    {
        var alias = Path.Combine(_scratch.FullName, "alias");
        CreateLink(alias, _root);
        Directory.CreateDirectory(Path.Combine(_root, "d"));
        Link("real", Path.Combine(_root, "d"));
        Link("aliased", Path.Combine(alias, "d"));
        var files = new LocalFileSystem(alias);
        foreach (var name in (string[])["real", "aliased"])
        {
            Assert.True(files.GetAttributes("/" + name).IsDirectory);
            Assert.Equal("/d", files.ReadLink("/" + name));
        }
    }

    /// <summary>
    /// Round 3 bug: a dangling link resolved as its parent, inside the root, so opening it with CREATE created its
    /// target, out of the root.
    /// </summary>
    [SkippableFact]
    public void DanglingLinksOutOfTheRootAreRefused()
    {
        var target = Path.Combine(_outside, "created");
        Link("l", target);
        Fails(SftpStatus.PermissionDenied, () => Open("/l", Write | Create));
        Fails(SftpStatus.PermissionDenied, () => _files.CreateDirectory("/l", SftpAttributes.None));
        Assert.False(File.Exists(target), "created out of the root");
        // A name that does not exist yet is still fine.
        Open("/new", Write | Create).Close();
        // The link itself can still be looked at, moved and removed.
        Assert.True(_files.GetLinkAttributes("/l").IsSymbolicLink);
        // Its target, a path of the server, is not told.
        Fails(SftpStatus.PermissionDenied, () => _files.ReadLink("/l"));
        _files.Rename("/l", "/m", false);
        _files.RemoveFile("/m");
        Fails(SftpStatus.NoSuchFile, () => _files.GetLinkAttributes("/m"));
    }

    /// <summary>
    /// Round 2 bug: <c>rmdir /</c> removed the served root once it was empty, and every request failed after. On
    /// Windows, names of dots and spaces are other names of the directory itself.
    /// </summary>
    [Fact]
    public void TheRootCannotBeRemoved()
    {
        foreach (var path in (string[])["/", ".", "/sub/.."])
        {
            Fails(SftpStatus.Failure, () => _files.RemoveDirectory(path));
        }

        foreach (var path in (string[])["/...", "/ ", "/.. ", "/. "])
        {
            var status = OperatingSystem.IsWindows() ? SftpStatus.PermissionDenied : SftpStatus.NoSuchFile;
            Fails(status, () => _files.RemoveDirectory(path));
            Fails(status, () => _files.RemoveFile(path));
            Fails(status, () => _files.Rename(path, "/moved", true));
        }

        Assert.True(Directory.Exists(_root));
        _files.CreateDirectory("/sub", SftpAttributes.None);
        _files.RemoveDirectory("/sub");
    }

    /// <summary>
    /// Round 3 bug: setting times by path opened it for writing, which fails on a directory (so <c>put -rp</c> could
    /// not keep directory times) and on a read-only file; and permissions went first, so a read-only mode with times
    /// changed the mode and then failed.
    /// </summary>
    [Fact]
    public void TimesOnDirectoriesAndReadOnlyFiles()
    {
        _files.CreateDirectory("/d", SftpAttributes.None);
        var times = new SftpAttributes { Times = (1_000_000, 2_000_000) };
        _files.SetAttributes("/d", times);
        Assert.Equal(2_000_000U, ModifiedTimeOf("/d"));
        File.WriteAllText(Path.Combine(_root, "f"), "x");
        _files.SetAttributes("/f", new SftpAttributes { Permissions = 0x124, Times = (1_000_000, 3_000_000) });
        Assert.Equal(3_000_000U, ModifiedTimeOf("/f"));
        Assert.Equal(0x8124U, _files.GetAttributes("/f").Permissions);
        // And again, now that the file is read-only.
        _files.SetAttributes("/f", times);
        Assert.Equal((1_000_000U, 2_000_000U), _files.GetAttributes("/f").Times);
        _files.SetAttributes("/f", new SftpAttributes { Permissions = 0x1A4 });
        Assert.Equal(0x81A4U, _files.GetAttributes("/f").Permissions);
        // The latest time there is.
        _files.SetAttributes("/f", new SftpAttributes { Times = (uint.MaxValue, uint.MaxValue) });
        Assert.Equal(uint.MaxValue, ModifiedTimeOf("/f"));

        uint? ModifiedTimeOf(string path) => _files.GetAttributes(path).Times?.Modified;
    }

    /// <summary>
    /// Round 11 bugs: CREATE without WRITE created nothing, and with EXCLUSIVE always failed; a path below a file was a
    /// failure rather than missing (on Unix).
    /// </summary>
    [Fact]
    public void CreatingForReadingAndPathsBelowAFile()
    {
        foreach (var (path, flags) in ((string, SftpOpenFlags)[])
            [("/a", Read | Create), ("/b", Read | Create | Exclusive)])
        {
            var file = Open(path, flags);
            Assert.Empty(file.Read(0, 10));
            Fails(SftpStatus.PermissionDenied, () => file.Write(0, "x"u8));
            file.Close();
            Assert.Equal(0UL, _files.GetAttributes(path).Size);
        }

        // Existing: opened, unless it must not exist.
        Open("/a", Read | Create).Close();
        Fails(SftpStatus.Failure, () => Open("/a", Read | Create | Exclusive));
        Fails(SftpStatus.Failure, () => Open("/a", Write | Create | Exclusive));

        Fails(SftpStatus.NoSuchFile, () => _files.GetAttributes("/a/below"));
        Fails(SftpStatus.NoSuchFile, () => _files.GetLinkAttributes("/a/below"));
        Fails(SftpStatus.NoSuchFile, () => Open("/a/below", Read));
        Fails(SftpStatus.NoSuchFile, () => Open("/a/below", Write | Create));
        Fails(SftpStatus.NoSuchFile, () => _files.CreateDirectory("/a/below", SftpAttributes.None));
    }

    [Fact]
    public void CreationAppliesThePermissions()
    {
        var file = _files.Open("/f", Write | Create, new SftpAttributes { Permissions = 0x8124 });
        file.Write(0, "x"u8);
        file.Close();
        Assert.Equal(0x8124U, _files.GetAttributes("/f").Permissions);
        _files.SetAttributes("/f", new SftpAttributes { Permissions = 0x1A4 });
        _files.CreateDirectory("/d", new SftpAttributes { Permissions = 0x41C0 });
        Assert.Equal(OperatingSystem.IsWindows() ? 0x41EDU : 0x41C0U, _files.GetAttributes("/d").Permissions);
    }

    [Fact]
    public void LargeDirectoriesComeInBatches()
    {
        for (var i = 0; i < 150; i++)
        {
            File.WriteAllText(Path.Combine(_root, $"é{i}"), string.Empty);
        }

        var listing = _files.OpenDirectory("/");
        Assert.Equal(100, listing.ReadEntries().Count);
        Assert.Equal(52, listing.ReadEntries().Count);
        Assert.Empty(listing.ReadEntries());
    }

    /// <summary>Through the server, exceptions of .NET become statuses, and disposing it closes the files.</summary>
    [Fact]
    public void Served()
    {
        using (var server = new SftpServer(_files))
        {
            Assert.Equal(
                SftpExtensions.All.Except(
                    [SftpExtensions.Statvfs, SftpExtensions.Fstatvfs, SftpExtensions.Hardlink]),
                server.Extensions);
            Assert.IsType<SftpResponse.Handle>(
                server.Handle(new SftpRequest.Open("/f", Write | Create, SftpAttributes.None)));
            Assert.Equal(SftpStatus.NoSuchFile, StatusOf(new SftpRequest.Open("/none", Read, SftpAttributes.None)));
            Assert.Equal(SftpStatus.NoSuchFile, StatusOf(new SftpRequest.Opendir("/none")));
            var longName = "/" + new string('n', 5000);
            Assert.Equal(SftpStatus.Failure, StatusOf(new SftpRequest.Mkdir(longName, SftpAttributes.None)));
            Assert.Equal(SftpStatus.OpUnsupported, StatusOf(new SftpRequest.Symlink("/l", "/f")));

            SftpStatus StatusOf(SftpRequest request) =>
                Assert.IsType<SftpResponse.Status>(server.Handle(request)).Code;
        }

        using var exclusive = File.Open(Path.Combine(_root, "f"), FileMode.Open, FileAccess.ReadWrite, FileShare.None);
    }

    [Fact]
    public void TheRootIsAnExistingDirectory()
    {
        Assert.ThrowsAny<IOException>(() => new LocalFileSystem(Path.Combine(_root, "none")));
        File.WriteAllText(Path.Combine(_root, "f"), string.Empty);
        Assert.ThrowsAny<IOException>(() => new LocalFileSystem(Path.Combine(_root, "f")));
    }

    private static void Fails(SftpStatus status, Action action)
    {
        var exception = Assert.ThrowsAny<Exception>(action);
        Assert.True(SftpException.StatusOf(exception) == status, $"{status} expected, got {exception}");
    }

    private static void CreateLink(string path, string target)
    {
        try
        {
            if (Directory.Exists(Path.Combine(Path.GetDirectoryName(path)!, target)))
            {
                Directory.CreateSymbolicLink(path, target);
            }
            else
            {
                File.CreateSymbolicLink(path, target);
            }
        }
        catch (IOException e) when (OperatingSystem.IsWindows())
        {
            Skip.If(true, $"symbolic links need a privilege or the developer mode: {e.Message}");
        }
    }

    private void Link(string name, string target) => CreateLink(Path.Combine(_root, name), target);

    private SftpFile Open(string path, SftpOpenFlags flags) => _files.Open(path, flags, SftpAttributes.None);

    /// <summary>
    /// Round 13 bug: a change of owner, which .NET cannot make, succeeded without changing anything.
    /// </summary>
    [Fact]
    public void AChangeOfOwnerIsNoEmptyPromise()
    {
        var file = Open("/f", Read | Write | Create);
        var other = new SftpAttributes { Owner = (1000, 1000), Times = (5, 6) };
        Fails(SftpStatus.OpUnsupported, () => _files.SetAttributes("/f", other));
        Assert.Equal(6u, _files.GetAttributes("/f").Times?.Modified);
        Fails(SftpStatus.OpUnsupported, () => file.SetAttributes(other with { Times = (5, 7) }));
        file.Close();
        Assert.Equal(7u, _files.GetAttributes("/f").Times?.Modified);
    }
}
