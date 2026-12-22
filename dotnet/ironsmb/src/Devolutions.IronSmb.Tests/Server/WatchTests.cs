using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Server;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>What the watch of a directory keeps, without a server.</summary>
public class WatchTests
{
    [Fact]
    public void CoversChildrenAndWithRecursionDescendants()
    {
        var shallow = Watching("srv/Data", recursive: false);
        Assert.True(Record(shallow, "srv/data/A.txt"));
        Assert.False(Record(shallow, "srv/data/sub/b.txt"));
        Assert.False(Record(shallow, "srv/data", FileAction.Modified));
        Assert.False(Record(shallow, "srv/other/c.txt"));
        Assert.Equal("A.txt", Assert.Single(shallow.Buffered).FileName);

        var deep = Watching("srv/data", recursive: true);
        Assert.True(Record(deep, "srv/data/sub/b.txt"));
        Assert.Equal(@"sub\b.txt", Assert.Single(deep.Buffered).FileName);

        var sizes = Watching("srv/data", recursive: false, CompletionFilter.Size);
        Assert.False(Record(sizes, "srv/data/a.txt"), "filtered out");
    }

    [Fact]
    public void FollowsItsDirectory()
    {
        var watch = Watching("d", recursive: false);
        Assert.True(Record(watch, "d/a"));
        Assert.False(Record(watch, "d", FileAction.RenamedOldName));
        watch.Directory = Local("e");
        Assert.True(Record(watch, "e/b"));
        Assert.False(Record(watch, "d/c"), "another directory now");
        Assert.Equal(["a", "b"], watch.Buffered.Select(change => change.FileName));
    }

    [Fact]
    public void CoalescesAndOverflows()
    {
        var watch = Watching("d", recursive: false);
        for (var i = 0; i < 3; i++)
        {
            Record(watch, "d/f", FileAction.Modified);
        }

        Assert.Single(watch.Buffered);
        for (var i = 0; i <= Watch.MaxBuffered; i++)
        {
            Record(watch, $"d/{i}");
        }

        Assert.True(watch.Overflow);
        Assert.Empty(watch.Buffered);
        Assert.Equal(NtStatus.NotifyEnumDir, watch.Take(uint.MaxValue).Status);
        Assert.False(watch.HasNews, "told once");
    }

    private static Watch Watching(
        string directory, bool recursive, CompletionFilter filter = CompletionFilter.FileName) =>
        new(Local(directory), recursive, filter);

    private static bool Record(Watch watch, string path, FileAction action = FileAction.Added) =>
        watch.Record(CompletionFilter.FileName, (Local(path), action));

    private static string Local(string path) =>
        Path.DirectorySeparatorChar + path.Replace('/', Path.DirectorySeparatorChar);
}
