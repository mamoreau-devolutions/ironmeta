using System.Text;

using Devolutions.IronGpo.Pdu;
using Devolutions.IronMeta.Core;

using Xunit;

namespace Devolutions.IronGpo.Tests;

/// <summary>The files of a policy: what is read, what is kept, and what is refused.</summary>
public class FileTests
{
    private const string Key = @"Software\Policies\Example";

    private static byte[] Utf16(string text) => [0xFF, 0xFE, .. Encoding.Unicode.GetBytes(text)];

    private static byte[] Latin1(string text) => Encoding.Latin1.GetBytes(text);

    [Fact]
    public void IniFilesKeepEveryByte()
    {
        foreach (var file in (byte[][])
        [
            [],
            Latin1("[General]\r\nVersion=65539\r\ndisplayName=New Group Policy Object\r\n"),
            // Without an end, with other ends, with a comment, a second section, a second key and bytes of a code page.
            Latin1("; caf\u00E9\n\n  [ General ] x\rversion = 1 \r\r\nVersion=2\r\n[Other]\n[General]\nVersion=3"),
            [0xEF, 0xBB, 0xBF, .. "[A]\r\nb=é"u8],
            Utf16("[Unicode]\r\nUnicode=yes\r\n[New Section]\r\n\"a=b\",0,\"D:(A;;GA;;;BA)\"\r\n\U0001F600"),
        ])
        {
            Assert.Equal(file, IniFile.Parse(file).ToBytes());
        }

        // Text that could not be written back.
        foreach (var file in (byte[][])[[0xFF, 0xFE, 0], [0xFF, 0xFE, 0, 0xD8], [0xEF, 0xBB, 0xBF, 0xFF]])
        {
            Assert.Throws<WireFormatException>(() => IniFile.Parse(file));
        }

        Assert.Throws<WireFormatException>(() => IniFile.Parse(new byte[FileText.MaxFile + 1]));
    }

    [Fact]
    public void IniChangesTouchOneLine()
    {
        var ini = IniFile.Parse(
            "; x\r\n[General]\r\nVersion = 1\r\nvERSION=2\r\nother=a==b\r\n\r\n[Next]\r\nline"u8);
        Assert.Equal(["General", "Next"], ini.Sections);
        Assert.Equal("1", ini.Get("GENERAL", "version"));
        Assert.Equal("a==b", ini.Get("General", "other"));
        Assert.Equal([new IniItem(null, "line")], ini.Items("Next"));
        ini.Set("general", "VERSION", "70000");
        ini.Set("General", "new", "");
        ini.Set("Next", "key", "\"v\"");
        ini.Set("Third", "a", "b");
        Assert.True(ini.RemoveKey("General", "OTHER"));
        Assert.False(ini.RemoveKey("General", "OTHER"));
        var text = "; x\r\n[General]\r\nVersion = 70000\r\nvERSION=2\r\nnew = \r\n\r\n[Next]\r\nline\r\nkey=\"v\"\r\n"
            + "[Third]\r\na=b\r\n";
        Assert.Equal(text, Encoding.Latin1.GetString(ini.ToBytes()));

        foreach (var (section, key, value) in ((string, string, string)[])
        [
            ("General", "a", "b\r\n[Privilege Rights]"), ("General", "a", "b\nc"), ("General", "a\0", "b"),
            ("General", "a=b", "c"), ("General", ";a", "c"), ("General", "[a]", "c"), ("General", "", "c"),
            ("General", "a", " c"), ("General", "a", "\u00E9"), ("a]b", "a", "c"), ("", "a", "c"),
        ])
        {
            Assert.Throws<ArgumentException>(() => ini.Set(section, key, value));
            Assert.Equal(text, Encoding.Latin1.GetString(ini.ToBytes()));
        }

        Assert.ThrowsAny<ArgumentException>(() => new IniFile(TextEncoding.Utf16).Set("a", "b", "\uD800"));
    }

    [Fact]
    public void GptIniVersions()
    {
        var gpt = GptIni.Parse(Latin1("[General]\r\nVersion=65539\r\ndisplayName=caf\u00E9\r\n"));
        Assert.Equal(new GpoVersion(3, 1), gpt.Version);
        gpt.Version = new GpoVersion(4, 1);
        Assert.Equal(Latin1("[General]\r\nVersion=65540\r\ndisplayName=caf\u00E9\r\n"), gpt.ToBytes());
        Assert.Equal("[General]\r\nVersion=0\r\n"u8.ToArray(), new GptIni(default).ToBytes());
        foreach (var file in (string[])
        [
            "[General]\r\n", "Version=1", "[General]\r\nVersion=4294967296", "[General]\r\nVersion=1x",
            "[General]\r\nVersion=",
        ])
        {
            Assert.Throws<WireFormatException>(() => GptIni.Parse(Latin1(file)));
        }
    }

    [Fact]
    public void VersionsOfAChange()
    {
        static VersionChange Raise(GpoVersion directory, GpoVersion sysvol, PolicySides sides) =>
            new GpoVersions(directory, sysvol).Raise(sides);

        var change = Raise(new(3, 1), new(3, 1), PolicySides.Machine);
        Assert.Equal(new VersionStep(new(3, 1), new(4, 1)), change.Directory);
        Assert.Equal(change.Directory, change.Sysvol);
        Assert.Equal(new GpoVersion(4, 2), Raise(new(3, 1), new(3, 1), PolicySides.Both).Sysvol.To);

        // The end of the numbers: never 0, and never one that a computer has seen in either place.
        change = Raise(new(ushort.MaxValue, 0), new(1, 0), PolicySides.Machine);
        Assert.Equal((new GpoVersion(2, 0), new GpoVersion(2, 0)), (change.Directory.To, change.Sysvol.To));

        // An interrupted change of the user's side stays visible after one of the computer's side, until it is repaired.
        var versions = new GpoVersions(new(3, 2), new(3, 1));
        Assert.Equal(PolicySides.User, versions.Apart);
        change = versions.Raise(PolicySides.Machine);
        Assert.Equal((new GpoVersion(4, 2), new GpoVersion(4, 1)), (change.Directory.To, change.Sysvol.To));
        change = versions.Repair();
        Assert.Equal((new GpoVersion(3, 3), new GpoVersion(3, 3)), (change.Directory.To, change.Sysvol.To));

        // The directory has a signed number.
        var version = new GpoVersion(5, 0x8000);
        Assert.Equal("-2147483643", version.ToAttribute());
        Assert.Equal(version, GpoVersion.Parse("-2147483643"));
        Assert.Equal(version, GpoVersion.Parse("2147483653"));
    }

    [Fact]
    public void RegistryPolicyBytes()
    {
        var policy = new RegistryPolicy();
        policy.Put(RegistryEntry.Set("A", "b", new RegistryValue.DWord(1)));
        var bytes = Latin1("PReg\x01\0\0\0[\0A\0\0\0;\0b\0\0\0;\0\x04\0\0\0;\0\x04\0\0\0;\0\x01\0\0\0]\0");
        Assert.Equal(bytes, policy.ToBytes());
        Assert.Equal(bytes, RegistryPolicy.Parse(bytes).ToBytes());

        // Cut anywhere but after the header, or with another signature, version, mark or size, it is an error.
        for (var end = 0; end < bytes.Length; end++)
        {
            if (end != 8)
            {
                Assert.Throws<WireFormatException>(() => RegistryPolicy.Parse(bytes.AsSpan(0, end)));
            }
        }

        foreach (var (offset, value) in ((int, byte)[])
            [(0, (byte)'X'), (4, 2), (8, (byte)'('), (14, (byte)','), (28, 5), (28, 3), (31, 0xFF), (38, (byte)')')])
        {
            var forged = bytes.ToArray();
            forged[offset] = value;
            Assert.Throws<WireFormatException>(() => RegistryPolicy.Parse(forged));
        }
    }

    [Fact]
    public void RegistryPolicyInstructions()
    {
        static RegistryEntry Entry(string name, RegistryValue value)
        {
            var (kind, data) = value.Encode();
            return Read(name, kind, data);
        }

        // As a file has it, also with what RegistryEntry does not write.
        static RegistryEntry Read(string name, uint kind, byte[] data)
        {
            var writer = new WireWriter();
            writer.WriteBytes("PReg\x01\0\0\0"u8);
            writer.WriteBytes(Encoding.Unicode.GetBytes($"[{Key}\0;{name}\0;"));
            writer.WriteUInt32LittleEndian(kind);
            writer.WriteUInt16LittleEndian(';');
            writer.WriteInt32LittleEndian(data.Length);
            writer.WriteUInt16LittleEndian(';');
            writer.WriteBytes(data);
            writer.WriteUInt16LittleEndian(']');
            var policy = RegistryPolicy.Parse(writer.WrittenSpan);
            Assert.Equal(writer.ToArray(), policy.ToBytes());
            return Assert.Single(policy.Entries);
        }

        static RegistryValue Text(string text) => new RegistryValue.Text(text);

        var one = new RegistryValue.DWord(1);
        foreach (var (entry, instruction) in ((RegistryEntry, RegistryInstruction)[])
        [
            (RegistryEntry.DeleteValue(Key, "a"), new RegistryInstruction.DeleteValue("a")),
            (RegistryEntry.DeleteAllValues(Key), new RegistryInstruction.DeleteAllValues()),
            (Entry("**Del.a.b", Text(" ")), new RegistryInstruction.DeleteValue("a.b")),
            (Entry("**DELVALS.", Text(" ")), new RegistryInstruction.DeleteAllValues()),
            (Entry("**SecureKey", one), new RegistryInstruction.SecureKey(true)),
            (Entry("**soft.a", new RegistryValue.QWord(7)),
                new RegistryInstruction.SetIfAbsent("a", new RegistryValue.QWord(7))),
            (Entry("", Text("default")), new RegistryInstruction.Set(Text("default"))),
            (Read("", 0, []), new RegistryInstruction.CreateKey()),
            // What nobody knows is said to be so, and not taken for the name of a value.
            (Entry("**Comment:x", Text("y")), new RegistryInstruction.Unknown()),
            (Entry("**SecureKey", Text("1")), new RegistryInstruction.Unknown()),
            (Entry("**del.a", one), new RegistryInstruction.Unknown()),
        ])
        {
            Assert.Equal(instruction, entry.Instruction);
        }

        var keys = Assert.IsType<RegistryInstruction.DeleteKeys>(RegistryEntry.DeleteKeys(Key, ["a", "b"]).Instruction);
        Assert.Equal(["a", "b"], keys.Names);
        var values = Assert.IsType<RegistryInstruction.DeleteValues>(Entry("**deletevalues", Text("a;b;")).Instruction);
        Assert.Equal(["a", "b"], values.Names);
    }

    [Fact]
    public void RegistryPolicyValues()
    {
        foreach (var value in (RegistryValue[])
        [
            new RegistryValue.Text("café"), new RegistryValue.ExpandText("%x%"), new RegistryValue.Binary([1, 2, 3]),
            new RegistryValue.DWord(7), new RegistryValue.DWordBigEndian(7), new RegistryValue.MultiText(["a", "b"]),
            new RegistryValue.MultiText([]), new RegistryValue.QWord(1UL << 40), new RegistryValue.Other(99, [1]),
        ])
        {
            var (kind, data) = value.Encode();
            Assert.Equivalent(value, RegistryValue.Decode(kind, data), strict: true);
        }

        // Data that a type cannot have, or text behind the end of the text, shows.
        foreach (var (kind, data) in ((uint, string)[])
            [(1, "a"), (1, "a\0\0\0b\0"), (1, "\0\u00D8"), (4, "\x01"), (7, "a\0"), (7, "a\0\0\0\0\0b\0\0\0\0\0")])
        {
            var other = Assert.IsType<RegistryValue.Other>(RegistryValue.Decode(kind, Latin1(data)));
            Assert.Equal((kind, data), (other.Kind, Encoding.Latin1.GetString(other.Data)));
        }

        foreach (var value in (RegistryValue[])
            [new RegistryValue.Text("a\0b"), new RegistryValue.Text("\uD800"), new RegistryValue.MultiText([""])])
        {
            Assert.ThrowsAny<ArgumentException>(() => value.Encode());
        }
    }

    [Fact]
    public void RegistryPolicyChanges()
    {
        static RegistryEntry Set(string name, uint number) =>
            RegistryEntry.Set(Key, name, new RegistryValue.DWord(number));

        var policy = new RegistryPolicy();
        policy.Put(Set("a", 1));
        policy.Put(Set("b", 1));
        policy.Put(RegistryEntry.DeleteAllValues(Key));

        // What is set last is not undone by what was there.
        policy.Put(Set("A", 2));
        Assert.Equal(["b", "**delvals.", "A"], policy.Entries.Select(entry => entry.Name));
        policy.Put(RegistryEntry.DeleteValue(Key.ToUpperInvariant(), "a"));
        Assert.Single(policy.Find(Key, "a"));
        Assert.Equal(3, policy.Entries.Count);
        Assert.Equal(1, policy.Remove(Key, "a"));
        policy.Put(RegistryEntry.DeleteAllValues(Key));
        Assert.Equal(["b", "**delvals."], policy.Entries.Select(entry => entry.Name));
        Assert.True(policy.Remove(policy.Entries[1]));

        foreach (var (key, name) in ((string, string)[])
        [
            ("", "a"), ("a\0", "a"), ("a", "a\0"), (@"\a", "a"), (@"a\\b", "a"), ("a", "**del.x"), ("a", "\uD800"),
            ("a", new string('n', 260)),
        ])
        {
            Assert.ThrowsAny<ArgumentException>(() => RegistryEntry.Set(key, name, new RegistryValue.DWord(1)));
        }

        Assert.Throws<ArgumentException>(() => RegistryEntry.DeleteKeys("a", ["b;c"]));
    }

    [Fact]
    public void SecurityTemplates()
    {
        const string Group = "*S-1-5-32-544";
        var file = Utf16(
            "[Unicode]\r\nUnicode=yes\r\n[System Access]\r\nMinimumPasswordLength = 7\r\nNewAdministratorName = \"x\"\r\n"
            + "[Registry Values]\r\nMACHINE\\System\\A\\B=4,1\r\n[Privilege Rights]\r\n"
            + "SeBackupPrivilege = *S-1-5-32-544, Backup Operators\r\nSeDenyBatchLogonRight =\r\n"
            + "[Group Membership]\r\n*S-1-5-32-544__Memberof =\r\n*S-1-5-32-544__Members = *S-1-5-21-1-500,x\r\n"
            + "[File Security]\r\n\"%SystemDrive%\\a,b=c\",2,\"D:P(A;;GA;;;BA)\"\r\n[Not Known]\r\nx y z\r\n"
            + "[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n");
        var template = SecurityTemplate.Parse(file);
        Assert.Equal(file, template.ToBytes());
        Assert.Equal("7", template.Get(SecuritySections.SystemAccess, "minimumpasswordlength"));
        Assert.Equal((4u, "1"), template.RegistryValue(@"MACHINE\System\A\B"));
        Assert.Null(template.RegistryValue(@"MACHINE\System\A\C"));
        Assert.Equal([Group, "Backup Operators"], template.AccountsWithRight("SeBackupPrivilege")!);

        // Nobody has it, which is not the same as no setting.
        Assert.Empty(template.AccountsWithRight("SeDenyBatchLogonRight")!);
        Assert.Null(template.AccountsWithRight("SeShutdownPrivilege"));
        Assert.Equal([Group], template.Groups);
        Assert.Empty(template.GroupsOf(Group)!);
        Assert.Equal(["*S-1-5-21-1-500", "x"], template.MembersOf(Group)!);
        var item = new ObjectSecurity(@"%SystemDrive%\a,b=c", 2, "D:P(A;;GA;;;BA)");
        Assert.Equal([item], template.Objects(SecuritySections.Files));

        template.SetObject(SecuritySections.Files, item with { Mode = 0 });
        Assert.Equal([item with { Mode = 0 }], template.Objects(SecuritySections.Files));
        Assert.True(template.RemoveObject(SecuritySections.Files, item.Name.ToUpperInvariant()));
        template.SetAccountsWithRight("SeBackupPrivilege", ["*S-1-5-32-551"]);
        template.SetAccountsWithRight("SeDenyBatchLogonRight", null);
        template.SetMembersOf(Group, []);
        template.Set(SecuritySections.SystemAccess, "MinimumPasswordLength", "14");
        var text = Encoding.Unicode.GetString(template.ToBytes());
        Assert.Contains("MinimumPasswordLength = 14\r\n", text);
        Assert.Contains("SeBackupPrivilege = *S-1-5-32-551\r\n", text);
        Assert.Contains("[Not Known]\r\nx y z\r\n", text);
        Assert.DoesNotContain("SeDenyBatchLogonRight", text);

        // An account must not become two, nor a line.
        foreach (var account in (string[])["a,b", "a\"", "", "a\r\nSeTcbPrivilege = b"])
        {
            Assert.Throws<ArgumentException>(() => template.SetAccountsWithRight("SeBackupPrivilege", [account]));
        }

        foreach (var (name, sddl) in ((string, string)[])[("a\"", ""), ("", ""), ("a", "\""), ("a\nb", "")])
        {
            Assert.Throws<ArgumentException>(
                () => template.SetObject(SecuritySections.Files, new ObjectSecurity(name, 0, sddl)));
        }

        Assert.Equal(text, Encoding.Unicode.GetString(template.ToBytes()));
        foreach (var line in (string[])["a", "a,b,c", "a,1", "a,1,b,c", "a=b", "\"a,1,b"])
        {
            var broken = SecurityTemplate.Parse(Latin1("[File Security]\n" + line));
            Assert.Throws<WireFormatException>(() => broken.Objects(SecuritySections.Files));
        }

        Assert.Equal(
            Utf16("[Unicode]\r\nUnicode=yes\r\n[Version]\r\nsignature=\"$CHICAGO$\"\r\nRevision=1\r\n"),
            new SecurityTemplate().ToBytes());
    }

    [Fact]
    public void Scripts()
    {
        var file = Utf16(
            "\r\n[Startup]\r\n1CmdLine=b.cmd\r\n1Parameters=\r\n0CmdLine=a.ps1\r\n0Parameters=-x \"1 2\"\r\nkept=1\r\n"
            + "[ScriptsConfig]\r\nStartExecutePSFirst=true\r\n");
        var scripts = PolicyScripts.Parse(file);
        Assert.Equal(file, scripts.ToBytes());
        PolicyScript[] startup = [new("a.ps1", "-x \"1 2\""), new("b.cmd")];
        Assert.Equal(startup, scripts.Get(ScriptEvent.Startup));
        Assert.Empty(scripts.Get(ScriptEvent.Logon));
        Assert.Equal(PowerShellOrder.First, scripts.GetPowerShellOrder(ScriptEvent.Logon));
        Assert.Equal(PowerShellOrder.NotConfigured, scripts.GetPowerShellOrder(ScriptEvent.Shutdown));

        scripts.Set(ScriptEvent.Startup, startup[1..]);
        scripts.Set(ScriptEvent.Shutdown, startup);
        scripts.SetPowerShellOrder(ScriptEvent.Shutdown, PowerShellOrder.Last);
        scripts = PolicyScripts.Parse(scripts.ToBytes());
        Assert.Equal(startup[1..], scripts.Get(ScriptEvent.Startup));
        Assert.Equal(startup, scripts.Get(ScriptEvent.Shutdown));
        Assert.Equal("1", scripts.Ini.Get("Startup", "kept"));
        Assert.Equal(PowerShellOrder.Last, scripts.GetPowerShellOrder(ScriptEvent.Logoff));

        var before = scripts.ToBytes();
        foreach (var script in (PolicyScript[])
            [new(""), new(new string('a', 260)), new("a\r\n1CmdLine=b"), new("a", " b")])
        {
            Assert.Throws<ArgumentException>(() => scripts.Set(ScriptEvent.Startup, [startup[0], script]));
            Assert.Equal(before, scripts.ToBytes());
        }

        var broken = PolicyScripts.Parse("[Logon]\n0Parameters=x\n99999999999CmdLine=y"u8);
        Assert.Throws<WireFormatException>(() => broken.Get(ScriptEvent.Logon));

        foreach (var (command, location, path) in ((string, ScriptLocation, string?)[])
        [
            ("a.ps1", ScriptLocation.Policy, @"Scripts\Logon\a.ps1"),
            (@"sub\a.ps1", ScriptLocation.Policy, @"Scripts\Logon\sub\a.ps1"),
            (@"\\server\share\a.cmd", ScriptLocation.Elsewhere, null),
            (@"C:\a.cmd", ScriptLocation.Elsewhere, null),
            (@"%windir%\a.cmd", ScriptLocation.Elsewhere, null),
            (@"..\Startup\a.cmd", ScriptLocation.Invalid, null),
            ("a.cmd:stream", ScriptLocation.Invalid, null),
            ("nul.cmd", ScriptLocation.Invalid, null),
        ])
        {
            Assert.Equal((location, path), new PolicyScript(command).Location(ScriptEvent.Logon));
        }
    }

    [Fact]
    public void PathsStayInThePolicy()
    {
        var id = new Guid("31B2F340-016D-11D2-945F-00C04FB984F9");
        var path = GpoPath.Create("example.com", id);
        Assert.Equal(("example.com", "sysvol"), (path.Server, path.Share));
        Assert.Equal(
            @"example.com\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf",
            path.Join(PolicySides.Machine, GpoFiles.SecurityTemplate));
        Assert.True(GpoPath.Parse(path.ToString().ToUpperInvariant()).IsInDomain("example.com", id));
        foreach (var other in (string[])[path.ToString().Replace(@"\\example.com", @"\\evil.example"), @"\\a\b\c"])
        {
            Assert.False(GpoPath.Parse(other).IsInDomain("example.com", id));
        }

        foreach (var name in (string[])
        [
            "", "..", @"a\..\..\b", "a/../b", ".", "...", ".. ", "a.", "a ", @"\a", @"a\\b", "C:a", "a:b", "a*", "a\0", "nul",
            "Com1.txt", "LPT\u00B9", "conin$", "aux .txt",
        ])
        {
            Assert.Throws<ArgumentException>(() => path.Join(name));
        }

        foreach (var name in (string[])["common.txt", "com", "com10", "lpts1", "a.b.c", ".a", "a b", "é"])
        {
            Assert.EndsWith(name, path.Join(name));
        }

        foreach (var other in (string[])
            ["", @"\\", @"\\a", @"\\a\b", @"C:\a\b", @"\\a\..\b", @"\\.\pipe\a", @"\\?\C:\a", @"\\a\b\"])
        {
            Assert.Throws<WireFormatException>(() => GpoPath.Parse(other));
        }
    }
}
