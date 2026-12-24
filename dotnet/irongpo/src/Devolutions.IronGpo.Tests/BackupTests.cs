using System.Text;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronMeta.Core;

using Xunit;

namespace Devolutions.IronGpo.Tests;

/// <summary>Permissions, loopback processing, the files of a policy, and backups.</summary>
public class BackupTests
{
    [Fact]
    public void Permissions()
    {
        var bytes = Descriptor(
            512,
            (5, 0, 0x100, true, 11),
            (0, 0, 0x0002_0094, false, 11),
            (0, 0x10, 0x000F_00FF, false, 512),
            (0, 0, 0x0002_00B7, false, 600),
            (1, 0, 0x100, false, 601),
            (0, 0x0A, 0x1000_0000, false, 602),
            (2, 0, 1, false, 603),
            (0x55, 0, 1, false, 604));
        var permissions = PolicyPermissions.Parse(bytes);
        Assert.Equal("S-1-5-512", permissions.Owner?.ToString());
        Assert.Equal((6, 1), (permissions.Entries.Count, permissions.UnknownEntries));
        Assert.True(permissions.Entries[2].IsInherited && permissions.Entries[5].IsInheritOnly);
        Assert.Equal(
            [
                new(Sid.Parse("S-1-5-11"), PermissionLevel.Read, true, false),
                new(Sid.Parse("S-1-5-512"), PermissionLevel.Full, false, false),
                new(Sid.Parse("S-1-5-600"), PermissionLevel.Edit, false, false),
                new(Sid.Parse("S-1-5-601"), PermissionLevel.None, false, true),
            ],
            permissions.Accounts);
        for (var end = 0; end < bytes.Length; end++)
        {
            Assert.ThrowsAny<WireFormatException>(() => PolicyPermissions.Parse(bytes.AsSpan(0, end)));
        }

        bytes[2] = 0;
        Assert.False(PolicyPermissions.Parse(bytes).HasList);
    }

    [Fact]
    public void Loopback()
    {
        const string Key = @"software\policies\Microsoft\Windows\System";
        Assert.Null(Mode());
        Assert.Null(Mode(RegistryEntry.Set(Key, "Other", new RegistryValue.DWord(1))));
        Assert.Equal(LoopbackMode.Merge, Mode(Set(1)));
        Assert.Equal(LoopbackMode.Replace, Mode(Set(2)));
        Assert.Equal(LoopbackMode.Off, Mode(Set(3)));

        // The bytes of both, as Put would replace the first one.
        var both = RegistryPolicy.Parse([.. File(Set(1)), .. File(Set(2))[8..]]);
        Assert.Equal(LoopbackMode.Replace, both.Loopback);
        var delete = RegistryEntry.DeleteValue(Key, "userpolicymode");
        Assert.Equal(LoopbackMode.Off, RegistryPolicy.Parse([.. File(Set(2)), .. File(delete)[8..]]).Loopback);
        var all = RegistryEntry.DeleteAllValues(Key);
        Assert.Equal(LoopbackMode.Off, RegistryPolicy.Parse([.. File(Set(2)), .. File(all)[8..]]).Loopback);

        static RegistryEntry Set(uint mode) => RegistryEntry.Set(Key, "UserPolicyMode", new RegistryValue.DWord(mode));
        static LoopbackMode? Mode(params RegistryEntry[] entries) => RegistryPolicy.Parse(File(entries)).Loopback;
        static byte[] File(params RegistryEntry[] entries)
        {
            var policy = new RegistryPolicy();
            Array.ForEach(entries, policy.Put);
            return policy.ToBytes();
        }
    }

    /// <summary>The text is the same in the tests of the Rust side: a backup of one can be read by the other.</summary>
    [Fact]
    public void Backups()
    {
        var backup = Backup();
        var files = backup.ToFiles();
        Assert.Equal(
            "\uFEFF" + """
            [Backup]
            Format=1
            DistinguishedName=CN={00000000-0000-0000-0000-000000000001},DC=example,DC=com
            Domain=example.com
            Controller=dc.example.com
            Created=1700000000
            [Attributes]
            objectClass=top
            objectClass=groupPolicyContainer
            displayName=Café = 1
            description=base64:YmFzZTY0OiB0d28NCmxpbmVzIA==
            empty=
            nTSecurityDescriptor=base64://4AAQ==
            [Links]
            2,3=OU=a=b,DC=example,DC=com
            [Folders]
            Folder=Machine
            Folder=User
            Folder=User\Empty
            [Files]
            22=GPT.INI
            0=Machine\a = b;.txt
            2=User\ café

            """.ReplaceLineEndings("\r\n"),
            Encoding.UTF8.GetString(files[^1].Data));
        var read = PolicyBackup.FromFiles(files);
        AssertSame(backup, read);
        Assert.Equal((backup.Created, backup.Domain, backup.Controller), (read.Created, read.Domain, read.Controller));
        Assert.Equal("Café = 1", read.ToContainer().DisplayName);
        Assert.Equal(new GpoVersion(1, 0), read.Files.GptIni?.Version);

        // Files that are missing, new or changed, and an index that leads elsewhere.
        for (var index = 0; index < files.Count; index++)
        {
            Refused([.. files.Take(index), .. files.Skip(index + 1)]);
        }

        Refused([.. files, new PolicyFile(@"Files\new", [])]);
        Refused([files[0] with { Data = [.. files[0].Data, 0] }, .. files.Skip(1)]);
        foreach (var (from, to) in ((string, string)[])
        [
            ("Format=1", "Format=2"),
            ("22=GPT.INI", "x=GPT.INI"),
            ("22=GPT.INI", "22"),
            ("//4AAQ==", "//4AAQ="),
            ("//4AAQ==", "//4AAR=="),
            ("2,3=", "2="),
            ("Folder=Machine", @"Folder=..\Machine"),
            ("Folder=Machine", "Folder=user"),
            ("Created=1700000000", "Created=99999999999999999"),
        ])
        {
            var text = Encoding.UTF8.GetString(files[^1].Data);
            Assert.Contains(from, text);
            Refused([.. files.SkipLast(1), files[^1] with { Data = Encoding.UTF8.GetBytes(text.Replace(from, to)) }]);
        }

        Assert.Throws<ArgumentException>(() => Backup(("a=b", [])).ToFiles());

        static void Refused(IReadOnlyList<PolicyFile> files) =>
            Assert.ThrowsAny<WireFormatException>(() => PolicyBackup.FromFiles(files));
    }

    [Fact]
    public void FilesOfAPolicy()
    {
        foreach (var names in (string[][])
            [["a", "A"], [@"..\a"], [@"a\..\..\b"], [@"C:\a"], [@"a\b", "a/B"]])
        {
            Assert.ThrowsAny<WireFormatException>(
                () => new PolicyFiles([.. names.Select(name => new PolicyFile(name, []))], []));
        }

        var files = new PolicyFiles([new PolicyFile(@"MACHINE\Registry.pol", new RegistryPolicy().ToBytes())], []);
        Assert.NotNull(files.Registry(PolicySides.Machine));
        Assert.Null(files.Registry(PolicySides.User));
        Assert.Null(files.GptIni);
        Assert.Throws<ArgumentException>(() => files.Registry(PolicySides.Machine | PolicySides.User));
    }

    /// <summary>All of a backup is in its files.</summary>
    internal static void AssertSame(PolicyBackup expected, PolicyBackup actual)
    {
        // The order of the files is that of the index.
        var (first, second) = (expected.ToFiles(), actual.ToFiles());
        Assert.Equal(first.Select(file => file.Path), second.Select(file => file.Path));
        foreach (var (a, b) in first.Zip(second))
        {
            Assert.True(a.Data.AsSpan().SequenceEqual(b.Data), a.Path);
        }
    }

    private static PolicyBackup Backup(params (string, byte[])[] more) => new()
    {
        DistinguishedName = "CN={00000000-0000-0000-0000-000000000001},DC=example,DC=com",
        Domain = "example.com",
        Controller = "dc.example.com",
        Created = DateTimeOffset.FromUnixTimeSeconds(1_700_000_000),
        Attributes =
        [
            ("objectClass", "top"u8.ToArray()),
            ("objectClass", "groupPolicyContainer"u8.ToArray()),
            ("displayName", "Café = 1"u8.ToArray()),
            ("description", "base64: two\r\nlines "u8.ToArray()),
            ("empty", []),
            ("nTSecurityDescriptor", [0xFF, 0xFE, 0, 1]),
            .. more,
        ],
        Links = [new BackupLink("OU=a=b,DC=example,DC=com", 2, 3)],
        Files = new PolicyFiles(
            [
                new("GPT.INI", "[General]\r\nVersion=1\r\n"u8.ToArray()),
                new(@"Machine\a = b;.txt", []),
                new(@"User\ café", [0, 0xFF]),
            ],
            ["Machine", "User", @"User\Empty"]),
    };

    /// <summary>An owner and entries: type, flags, mask, whether for "Apply Group Policy", last part of <c>S-1-5-n</c>.</summary>
    private static byte[] Descriptor(uint owner, params (byte Kind, byte Flags, uint Mask, bool IsApply, uint Last)[] entries)
    {
        var apply = new Guid("edacfd8f-ffb3-11d1-b41d-00a0c968f939").ToByteArray();
        var list = new List<byte>();
        foreach (var (kind, flags, mask, isApply, last) in entries)
        {
            byte[] entry = [.. BitConverter.GetBytes(mask), .. isApply ? [1, 0, 0, 0, .. apply] : (byte[])[], .. MakeSid(last)];
            list.AddRange([kind, flags, .. BitConverter.GetBytes((ushort)(entry.Length + 4)), .. entry]);
        }

        return
        [
            1, 0, 4, 0x80, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 32, 0, 0, 0,
            .. MakeSid(owner),
            4, 0, .. BitConverter.GetBytes((ushort)(list.Count + 8)), .. BitConverter.GetBytes((ushort)entries.Length), 0, 0,
            .. list,
        ];

        static byte[] MakeSid(uint last) => [1, 1, 0, 0, 0, 0, 0, 5, .. BitConverter.GetBytes(last)];
    }
}
