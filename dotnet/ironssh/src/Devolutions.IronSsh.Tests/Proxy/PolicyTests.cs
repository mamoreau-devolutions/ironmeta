using Devolutions.IronSsh.Pdu;
using Devolutions.IronSsh.Proxy;
using Devolutions.IronSsh.Sftp;
using Xunit;

namespace Devolutions.IronSsh.Tests.Proxy;

public class PolicyTests
{
    [Theory]
    [InlineData("*", "", true)]
    [InlineData("ls *", "ls -la", true)]
    [InlineData("ls *", "cat x", false)]
    [InlineData("db?.corp:54*", "db1.corp:5432", true)]
    [InlineData("db?.corp:5432", "db12.corp:5432", false)]
    [InlineData("*a*b*", "xxaYYbzz", true)]
    [InlineData("*a*b", "xxaYYbzz", false)]
    [InlineData("a?b", "a\U0001F600b", true)]
    [InlineData("a??b", "a\U0001F600b", false)]
    [InlineData("", "x", false)]
    [InlineData("", "", true)]
    public void Wildcards(string pattern, string text, bool matches) =>
        Assert.Equal(matches, Allow.Only(pattern).Allows(text));

    /// <summary><c>2001:db8::1:*</c> let the host <c>2001:db8::1:5</c> through.</summary>
    [Theory]
    [InlineData("2001:db8::1:*", "2001:db8::1", 22, true)]
    [InlineData("[2001:db8::1]:22", "2001:db8::1", 22, true)]
    [InlineData("2001:db8::*:443", "2001:db8::1:5", 443, true)]
    [InlineData("db?.corp:54*", "db1.corp", 5432, true)]
    [InlineData("*:443", "anything", 443, true)]
    [InlineData("*", "::1", 22, true)]
    [InlineData(":8080", "", 8080, true)]
    [InlineData("2001:db8::1:*", "2001:db8::1:5", 22, false)]
    [InlineData("[2001:db8::1]:*", "2001:db8::1:5", 22, false)]
    [InlineData("db.corp:*", "db.corp:x", 22, false)]
    [InlineData("*:443", "host:443", 22, false)]
    [InlineData("db.corp:443", "db.corp", 4430, false)]
    [InlineData("*:443", "a\0b", 443, false)]
    public void ForwardingPatternsTellTheHostFromThePort(string pattern, string host, uint port, bool matches)
    {
        var policy = ProxyPolicy.DenyAll with
        {
            LocalForwarding = Allow.Only(pattern),
            RemoteForwarding = Allow.Only(pattern),
        };
        Assert.Equal(matches, policy.Allows(new ChannelType.DirectTcpip(host, port, "", 0)));
        Assert.Equal(matches, policy.Allows(new GlobalRequestKind.TcpipForward(host, port)));
    }

    [Theory]
    [InlineData("/a/./b/../c//", null, "/a/c")]
    [InlineData("/../..", null, "/")]
    [InlineData("x/../../etc", "/home/u", "/home/etc")]
    [InlineData("x", null, null)]
    [InlineData(@"C:\Data\f", null, "/C:/Data/f")]
    public void Normalization(string path, string? home, string? normalized) =>
        Assert.Equal(normalized, RemotePath.Normalize(path, home));

    private static SftpRequest Open(string path, SftpOpenFlags flags = SftpOpenFlags.Read) =>
        new SftpRequest.Open(path, flags, new SftpAttributes());

    [Fact]
    public void ReadOnlyAndRoots()
    {
        var policy = new SftpPolicy { IsReadOnly = true, Roots = ["/srv/share"], Home = "/srv/share/u" };
        Assert.True(policy.Allows(Open("/srv/share/a")));
        Assert.True(policy.Allows(Open("docs/a")));
        Assert.False(policy.Allows(Open("/srv/share/a", SftpOpenFlags.Read | SftpOpenFlags.Write)));
        Assert.False(policy.Allows(Open("/srv/shared/a")));
        Assert.False(policy.Allows(Open("/srv/share/../x")));
        Assert.False(policy.Allows(Open("../../../etc/passwd")));
        Assert.True(policy.Allows(new SftpRequest.Opendir("/srv/share")));
        Assert.False(policy.Allows(new SftpRequest.Remove("/srv/share/a")));
        Assert.True(policy.Allows(new SftpRequest.Realpath("/")));
        Assert.False(policy.Allows(new SftpRequest.Extended("x@vendor", [])));
        Assert.False(policy.Allows(new SftpExtendedRequest.PosixRename("/srv/share/a", "/srv/share/b").ToRequest()));
        Assert.False(policy.Allows(new SftpExtendedRequest.Statvfs("/etc").ToRequest()));
        Assert.True(policy.Allows(new SftpExtendedRequest.Statvfs("/srv/share").ToRequest()));

        var writable = new SftpPolicy { Roots = ["/C:/Data"], IgnoresCase = true };
        Assert.True(writable.Allows(Open(@"c:\data\new", SftpOpenFlags.Write | SftpOpenFlags.Create)));
        Assert.False(writable.Allows(Open("relative")));
        Assert.True(writable.Allows(new SftpRequest.Symlink("/C:/Data/l", "sub/f")));
        Assert.False(writable.Allows(new SftpRequest.Symlink("/C:/Data/l", "../Windows")));
        Assert.True(new SftpPolicy().Allows(new SftpRequest.Extended("x@vendor", [])));
        Assert.True(new SftpPolicy { Roots = ["/"] }.Allows(Open("/etc/x")));
    }

    /// <summary>On a Unix server, these name files of <c>/etc/profile.d</c> and <c>/srv</c>.</summary>
    [Fact]
    public void BackslashesDoNotHideAUnixPath()
    {
        var policy = new SftpPolicy { Roots = ["/srv/share"], Home = "/srv/share" };
        Assert.False(policy.Allows(Open(@"/etc/profile.d/x\..\..\..\srv\share\f.sh", SftpOpenFlags.Write)));
        Assert.True(policy.Allows(Open(@"/srv/share/a\b")));
        Assert.False(policy.Allows(new SftpRequest.Symlink(@"/srv/share/a\b", "../x")));
        Assert.False(policy.Allows(Open(@"/srv/share/a\..\..\x")));

        // Without a `..`: under the root on Windows, beside it on Unix.
        Assert.False(policy.Allows(Open(@"/srv\share\x")));
        Assert.False(policy.Allows(new SftpRequest.Symlink("/srv/share/l", @"\srv\share\x") with { Link = @"/srv\share\l" }));
    }

    /// <summary>A path that is not UTF-8 is compared as its bytes, in every request that has one.</summary>
    [Fact]
    public void PathsThatAreNotUtf8()
    {
        var policy = new SftpPolicy { Roots = ["/caf\uDCE9"], Home = "/caf\uDCE9/h", IgnoresCase = true };
        Assert.All(
            new[]
            {
                ("/caf\uDCE9/a", true), ("/CAF\uDCE9/a\\\uDCE8", true), ("\uDCE8", true), ("/caf\uDCE8/a", false),
                ("/caf\uDCE9\uDCE9/a", false), ("/caf\uFFFD/a", false), (@"/caf\xE9/a", false), ("/caf\uDCE9/\uDCE9/../a", false),
            },
            item => Assert.All(
                new SftpRequest[]
                {
                    new SftpRequest.Stat(item.Item1), new SftpRequest.Rename(item.Item1, "/caf\uDCE9/b"),
                    new SftpRequest.Symlink("/caf\uDCE9/b", item.Item1),
                    new SftpExtendedRequest.Hardlink("/caf\uDCE9/b", item.Item1).ToRequest(),
                },
                request => Assert.Equal(item.Item2, policy.Allows(SftpRequest.DecodePacket(request.EncodePacket(1)[4..]).Request))));
    }

    /// <summary>
    /// Rust, round 12: <c>..</c> was resolved as text, but a server follows links first. With <c>/srv/share/x/y/d</c> a link to
    /// <c>/srv/share</c>, or a relative link moved up, a client could leave the roots.
    /// </summary>
    [Fact]
    public void ParentsDoNotLeaveTheRootsThroughLinks()
    {
        var policy = new SftpPolicy { Roots = ["/srv/share"], Home = "/srv/share/a/u" };
        Assert.All(
            ["/srv/share/x/y/d/../../etc/passwd", @"/srv/share/x/y/d\..\..\etc", "../../x", "/srv/share/x\0y"],
            path => Assert.False(policy.Allows(Open(path))));
        Assert.True(policy.Allows(Open("/srv/share/..x/y..")));
        Assert.False(policy.Allows(new SftpRequest.Symlink("/srv/share/x/y/l", "../../passwd")));
        Assert.True(policy.Allows(new SftpRequest.Symlink("/srv/share/x/y/l", "/srv/share/f")));
        Assert.True(new SftpPolicy().Allows(new SftpRequest.Symlink("/x/l", "../f")));
    }

    /// <summary>Rust, round 12: <c>/run/app/*</c> let <c>/run/app/../docker.sock</c> through.</summary>
    [Theory]
    [InlineData("/run/app/web.sock", true)]
    [InlineData("/run/app/../docker.sock", false)]
    [InlineData("/run/docker.sock\0/run/app/x", false)]
    public void ParentsDoNotLeaveASocketPattern(string path, bool allowed)
    {
        var policy = ProxyPolicy.DenyAll with { SocketForwarding = Allow.Only("/run/app/*") };
        Assert.Equal(allowed, policy.Allows(new ChannelType.DirectStreamlocal(path)));
        Assert.Equal(allowed, policy.Allows(new GlobalRequestKind.StreamlocalForward(path)));
    }

    /// <summary>Rust, round 12: a NUL hid the rest of a value from a server that stops at it.</summary>
    [Fact]
    public void PatternsDoNotMatchANul()
    {
        Assert.False(Allow.Only("*.corp:5432").Allows("evil.example\0.corp:5432"));
        Assert.True(Allow.All.Allows("x\0"));
    }

    [Fact]
    public void ChannelsAndRequests()
    {
        var policy = ProxyPolicy.DenyAll with
        {
            Sessions = true,
            Commands = Allow.Only("whoami", "ls *"),
            Subsystems = Allow.Only("sftp"),
            LocalForwarding = Allow.Only("db.corp:5432"),
        };
        var agent = new ChannelRequestKind.Other(ChannelRequestKind.AuthAgentName, []);
        Assert.True(policy.Allows(new ChannelType.Session()));
        Assert.True(policy.Allows(new ChannelRequestKind.Exec("whoami")));
        Assert.True(policy.Allows(new ChannelRequestKind.Exec("ls /tmp")));
        Assert.False(policy.Allows(new ChannelRequestKind.Exec("whoami\nrm -rf /")));
        Assert.False(policy.Allows(new ChannelRequestKind.Exec("ls \nrm -rf /")));
        Assert.False(policy.Allows(new ChannelRequestKind.Exec("rm x")));

        // Round 13 bug: a command of several lines was refused even where every command may run.
        Assert.True(ProxyPolicy.AllowAll.Allows(new ChannelRequestKind.Exec("cd /tmp\nls")));
        Assert.False(ProxyPolicy.DenyAll.Allows(new ChannelRequestKind.Exec("cd /tmp\nls")));
        Assert.False(policy.Allows(new ChannelRequestKind.Shell()));
        Assert.True(policy.Allows(new ChannelRequestKind.Subsystem("sftp")));
        Assert.True(policy.Allows(new ChannelRequestKind.Signal("INT")));
        Assert.True(policy.Allows(new ChannelRequestKind.Other("break", [])));
        Assert.False(policy.Allows(new ChannelRequestKind.Other("x@vendor", [])));
        Assert.False(policy.Allows(agent));
        Assert.True(ProxyPolicy.AllowAll.Allows(agent));
        Assert.True(policy.Allows(new ChannelType.DirectTcpip("db.corp", 5432, "127.0.0.1", 1)));
        Assert.False(policy.Allows(new ChannelType.DirectTcpip("db.corp", 22, "127.0.0.1", 1)));
        Assert.False(policy.Allows(new ChannelType.ForwardedTcpip("localhost", 1, "127.0.0.1", 1)));
        Assert.False(policy.Allows(new GlobalRequestKind.TcpipForward("localhost", 0)));
        Assert.True(policy.Allows(new GlobalRequestKind.Other("keepalive@openssh.com", [])));
        Assert.False(policy.Allows(new GlobalRequestKind.Other("x@vendor", [])));

        var docker = ProxyPolicy.DenyAll with { SocketForwarding = Allow.Only("/var/run/docker.sock") };
        Assert.True(docker.Allows(new ChannelType.DirectStreamlocal("/var/run/docker.sock")));
        Assert.False(docker.Allows(new ChannelType.DirectStreamlocal("/run/other.sock")));
        Assert.False(policy.Allows(new ChannelType.DirectStreamlocal("/var/run/docker.sock")));
        Assert.True(docker.Allows(new GlobalRequestKind.StreamlocalForward("/var/run/docker.sock")));
        Assert.False(docker.Allows(new GlobalRequestKind.StreamlocalForward("/tmp/x")));
    }
}
