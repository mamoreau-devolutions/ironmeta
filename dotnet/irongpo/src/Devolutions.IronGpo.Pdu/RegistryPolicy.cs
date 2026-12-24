using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary>What an entry of <c>registry.pol</c> does.</summary>
public abstract record RegistryInstruction
{
    private RegistryInstruction()
    {
    }

    /// <summary>Makes the key, and nothing in it.</summary>
    public sealed record CreateKey : RegistryInstruction;

    public sealed record Set(RegistryValue Value) : RegistryInstruction;

    /// <summary><c>**soft.</c>: sets this value unless it exists.</summary>
    public sealed record SetIfAbsent(string Name, RegistryValue Value) : RegistryInstruction;

    /// <summary><c>**del.</c></summary>
    public sealed record DeleteValue(string Name) : RegistryInstruction;

    /// <summary><c>**DeleteValues</c></summary>
    public sealed record DeleteValues(IReadOnlyList<string> Names) : RegistryInstruction;

    /// <summary><c>**delvals.</c>: deletes all values of the key.</summary>
    public sealed record DeleteAllValues : RegistryInstruction;

    /// <summary><c>**DeleteKeys</c>: deletes these keys right below the key.</summary>
    public sealed record DeleteKeys(IReadOnlyList<string> Names) : RegistryInstruction;

    /// <summary><c>**SecureKey</c>: whether only administrators and the system may change the key.</summary>
    public sealed record SecureKey(bool IsSecure) : RegistryInstruction;

    /// <summary>
    /// Another special name, or one with the wrong type. Nobody can tell what a computer does with it.
    /// </summary>
    public sealed record Unknown : RegistryInstruction;
}

/// <summary>One instruction, as it is in the file.</summary>
public sealed class RegistryEntry
{
    private static readonly RegistryValue Space = new RegistryValue.Text(" ");

    internal RegistryEntry(string key, string name, uint kind, byte[] data)
    {
        Key = key;
        Name = name;
        Kind = kind;
        Data = data;
    }

    /// <summary>The key, without its root: <c>HKLM</c> for a computer and <c>HKCU</c> for a user.</summary>
    public string Key { get; }

    /// <summary>The name of the value, or a special name that starts with <c>**</c>.</summary>
    public string Name { get; }

    /// <summary>The type of the value, such as 4 for <c>REG_DWORD</c>.</summary>
    public uint Kind { get; }

    public ReadOnlyMemory<byte> Data { get; }

    public RegistryValue Value => RegistryValue.Decode(Kind, Data.Span);

    public RegistryInstruction Instruction
    {
        get
        {
            if (!Name.StartsWith("**", StringComparison.Ordinal))
            {
                return Name.Length == 0 && Kind == RegistryValue.None && Data.IsEmpty
                    ? new RegistryInstruction.CreateKey()
                    : new RegistryInstruction.Set(Value);
            }

            if (Strip("**soft.") is { } soft)
            {
                return new RegistryInstruction.SetIfAbsent(soft, Value);
            }

            return (Name.ToUpperInvariant(), Value) switch
            {
                ("**DELETEVALUES", RegistryValue.Text text) => new RegistryInstruction.DeleteValues(List(text.Value)),
                ("**DELETEKEYS", RegistryValue.Text text) => new RegistryInstruction.DeleteKeys(List(text.Value)),
                ("**DELVALS." or "**DELVALS", RegistryValue.Text) => new RegistryInstruction.DeleteAllValues(),
                ("**SECUREKEY", RegistryValue.DWord number) => new RegistryInstruction.SecureKey(number.Value == 1),
                (_, RegistryValue.Text) when Strip("**del.") is { } name => new RegistryInstruction.DeleteValue(name),
                _ => new RegistryInstruction.Unknown(),
            };
        }
    }

    /// <summary>The one value that the entry is about.</summary>
    internal string? Target => Instruction switch
    {
        RegistryInstruction.Set => Name,
        RegistryInstruction.SetIfAbsent soft => soft.Name,
        RegistryInstruction.DeleteValue delete => delete.Name,
        _ => null,
    };

    /// <summary>Sets a value. The name of the default value of a key is empty.</summary>
    /// <exception cref="ArgumentException">The key, the name or the value cannot be in the registry.</exception>
    public static RegistryEntry Set(string key, string name, RegistryValue value) =>
        name.StartsWith("**", StringComparison.Ordinal)
            ? throw new ArgumentException($"'{name}' is not the name of a value.")
            : Create(key, name, value);

    /// <summary>Deletes a value.</summary>
    /// <exception cref="ArgumentException">The key or the name cannot be in the registry.</exception>
    public static RegistryEntry DeleteValue(string key, string name) => Create(key, "**del." + name, Space);

    /// <summary>Deletes all values of a key.</summary>
    /// <exception cref="ArgumentException">The key cannot be in the registry.</exception>
    public static RegistryEntry DeleteAllValues(string key) => Create(key, "**delvals.", Space);

    /// <summary>Deletes keys right below a key.</summary>
    /// <exception cref="ArgumentException">The key or a name cannot be in the registry.</exception>
    public static RegistryEntry DeleteKeys(string key, IReadOnlyList<string> names) =>
        names.Any(name => name.Length == 0 || name.AsSpan().IndexOfAny(';', '\\') >= 0)
            ? throw new ArgumentException("A name of a key is empty, or has a character that it cannot have.")
            : Create(key, "**DeleteKeys", new RegistryValue.Text(string.Join(';', names)));

    internal bool IsSame(RegistryEntry other) =>
        Key == other.Key && Name == other.Name && Kind == other.Kind && Data.Span.SequenceEqual(other.Data.Span);

    internal bool IsFor(string key, string name) =>
        FileText.Same(Key, key) && Target is { } target && FileText.Same(target, name);

    private static RegistryEntry Create(string key, string name, RegistryValue value)
    {
        if (key.Length == 0 || key.Contains('\0') || name.Contains('\0'))
        {
            throw new ArgumentException("A key has no name, or a name has a NUL.");
        }

        if (key.StartsWith('\\') || key.EndsWith('\\') || key.Contains(@"\\"))
        {
            throw new ArgumentException($"'{key}' is not the name of a key.");
        }

        if (name.Length > 259)
        {
            throw new ArgumentException("A name has more than 259 characters.");
        }

        // Refuses half of a pair of surrogates.
        FileText.EncodeUtf16(key);
        FileText.EncodeUtf16(name);
        var (kind, data) = value.Encode();
        return new RegistryEntry(key, name, kind, data);
    }

    private static string[] List(string text) => text.Split(';', StringSplitOptions.RemoveEmptyEntries);

    /// <summary>What follows a prefix, whatever the case of the prefix.</summary>
    private string? Strip(string prefix) =>
        Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? Name[prefix.Length..] : null;
}

/// <summary>
/// <c>registry.pol</c>: what a policy does to the registry of a computer or a user, in this order (MS-GPREG). Every entry is
/// kept as it was read, also when its type or its special name is not known.
/// </summary>
public sealed class RegistryPolicy
{
    private const uint Version = 1;

    private readonly List<RegistryEntry> _entries = [];

    private static ReadOnlySpan<byte> Signature => "PReg"u8;

    public IReadOnlyList<RegistryEntry> Entries => _entries;

    /// <summary>Puts other entries in place of some of them, and says whether there were any.</summary>
    internal bool Map(Func<RegistryEntry, RegistryEntry> map)
    {
        var isChanged = false;
        for (var index = 0; index < _entries.Count; index++)
        {
            var entry = map(_entries[index]);
            isChanged |= !ReferenceEquals(entry, _entries[index]);
            _entries[index] = entry;
        }

        return isChanged;
    }

    /// <summary>
    /// What this policy sets for loopback processing, from the settings for computers. Null when it says nothing about it.
    /// </summary>
    public LoopbackMode? Loopback
    {
        get
        {
            const string Key = @"Software\Policies\Microsoft\Windows\System";
            const string Name = "UserPolicyMode";

            LoopbackMode? mode = null;
            foreach (var entry in _entries.Where(entry => FileText.Same(entry.Key, Key)))
            {
                mode = entry.Instruction switch
                {
                    RegistryInstruction.Set(var value) when FileText.Same(entry.Name, Name) => value switch
                    {
                        RegistryValue.DWord(1) => LoopbackMode.Merge,
                        RegistryValue.DWord(2) => LoopbackMode.Replace,
                        _ => LoopbackMode.Off,
                    },
                    RegistryInstruction.DeleteValue(var name) when FileText.Same(name, Name) => LoopbackMode.Off,
                    RegistryInstruction.DeleteValues(var names) when names.Any(name => FileText.Same(name, Name)) =>
                        LoopbackMode.Off,
                    RegistryInstruction.DeleteAllValues => LoopbackMode.Off,
                    _ => mode,
                };
            }

            return mode;
        }
    }

    /// <summary>
    /// Reads the whole file. A computer skips a file without the signature, and so an error is all that there is to say.
    /// </summary>
    /// <exception cref="WireFormatException">It is not such a file, or ends in an entry.</exception>
    public static RegistryPolicy Parse(ReadOnlySpan<byte> bytes)
    {
        FileText.CheckSize(bytes);
        var reader = new WireReader(bytes);
        if (!reader.ReadBytes(4).SequenceEqual(Signature) || reader.ReadUInt32LittleEndian() != Version)
        {
            throw new WireFormatException("registry.pol does not start as it must.");
        }

        var policy = new RegistryPolicy();
        while (!reader.IsEmpty)
        {
            Expect(ref reader, '[');
            var key = ReadText(ref reader);
            Expect(ref reader, ';');
            var name = ReadText(ref reader);
            Expect(ref reader, ';');
            var kind = reader.ReadUInt32LittleEndian();
            Expect(ref reader, ';');
            var size = reader.ReadUInt32LittleEndian();
            Expect(ref reader, ';');
            if (size > reader.Remaining)
            {
                throw new WireFormatException("registry.pol ends in an entry.");
            }

            var data = reader.ReadBytes((int)size).ToArray();
            Expect(ref reader, ']');
            policy._entries.Add(new RegistryEntry(key, name, kind, data));
        }

        return policy;
    }

    public byte[] ToBytes()
    {
        var writer = new WireWriter();
        writer.WriteBytes(Signature);
        writer.WriteUInt32LittleEndian(Version);
        foreach (var entry in _entries)
        {
            writer.WriteUInt16LittleEndian('[');
            foreach (var name in (string[])[entry.Key, entry.Name])
            {
                writer.WriteBytes(FileText.EncodeUtf16(name));
                writer.WriteUInt16LittleEndian(0);
                writer.WriteUInt16LittleEndian(';');
            }

            writer.WriteUInt32LittleEndian(entry.Kind);
            writer.WriteUInt16LittleEndian(';');
            writer.WriteInt32LittleEndian(entry.Data.Length);
            writer.WriteUInt16LittleEndian(';');
            writer.WriteBytes(entry.Data.Span);
            writer.WriteUInt16LittleEndian(']');
        }

        return writer.ToArray();
    }

    /// <summary>The entries for one value: those that set or delete it by its name. The last one counts.</summary>
    public IEnumerable<RegistryEntry> Find(string key, string name) => _entries.Where(entry => entry.IsFor(key, name));

    /// <summary>
    /// Puts an entry at the end, where nothing undoes it, in the place of those for the same value.
    /// </summary>
    public void Put(RegistryEntry entry)
    {
        if (entry.Target is { } name)
        {
            Remove(entry.Key, name);
        }
        else
        {
            _entries.RemoveAll(entry.IsSame);
        }

        _entries.Add(entry);
    }

    /// <summary>
    /// Takes out the entries for one value, so that the policy says nothing about it: "not configured". Gives how many.
    /// </summary>
    public int Remove(string key, string name) => _entries.RemoveAll(entry => entry.IsFor(key, name));

    /// <summary>Takes out one entry, whatever it does.</summary>
    public bool Remove(RegistryEntry entry) => _entries.Remove(entry);

    private static void Expect(ref WireReader reader, char c)
    {
        if (reader.ReadUInt16LittleEndian() != c)
        {
            throw new WireFormatException($"registry.pol has no '{c}' where it must be.");
        }
    }

    /// <summary>A text up to its NUL.</summary>
    private static string ReadText(ref WireReader reader)
    {
        var rest = reader.RemainingSpan;
        var units = System.Runtime.InteropServices.MemoryMarshal.Cast<byte, char>(rest);
        var length = units.IndexOf('\0');
        if (length < 0)
        {
            throw new WireFormatException("registry.pol has a text without an end.");
        }

        var text = FileText.DecodeUtf16(reader.ReadBytes(2 * length));
        reader.Skip(2);
        return text;
    }
}
