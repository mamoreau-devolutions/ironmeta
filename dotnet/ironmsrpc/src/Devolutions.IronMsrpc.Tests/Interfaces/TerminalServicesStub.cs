using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// Writes a stub by hand, member by member as the IDL has them: it knows how wide a member is and how it is aligned,
/// and nothing about structures. With NDR 2.0 and without pointers that is the layout of a C compiler too.
/// </summary>
internal sealed class TerminalServicesStub(NdrSyntax syntax = NdrSyntax.Ndr20)
{
    private readonly List<byte> _bytes = [];
    private uint _nextReferent = 0x0002_0000;

    public bool Is64 => syntax == NdrSyntax.Ndr64;

    public byte[] ToArray() => [.. _bytes];

    public TerminalServicesStub Align(int alignment)
    {
        while (_bytes.Count % alignment != 0)
        {
            _bytes.Add(0);
        }

        return this;
    }

    /// <summary>The alignment that only NDR64 has: at the end of a structure and around the arm of a union.</summary>
    public TerminalServicesStub Align64(int alignment) => Is64 ? Align(alignment) : this;

    public TerminalServicesStub Bytes(params byte[] bytes)
    {
        _bytes.AddRange(bytes);
        return this;
    }

    public TerminalServicesStub Zeros(int count) => Bytes(new byte[count]);

    public TerminalServicesStub U16(params ushort[] values)
    {
        Align(2);
        foreach (var value in values)
        {
            Bytes((byte)value, (byte)(value >> 8));
        }

        return this;
    }

    public TerminalServicesStub U32(params uint[] values)
    {
        Align(4);
        foreach (var value in values)
        {
            U16((ushort)value, (ushort)(value >> 16));
        }

        return this;
    }

    public TerminalServicesStub U64(params ulong[] values)
    {
        Align(8);
        foreach (var value in values)
        {
            U32((uint)value, (uint)(value >> 32));
        }

        return this;
    }

    public TerminalServicesStub Time(DateTime time) => U64((ulong)time.ToFileTimeUtc());

    /// <summary>An <c>enum</c>, which is wider in NDR64.</summary>
    public TerminalServicesStub Enum(ushort value) => Is64 ? U32(value) : U16(value);

    /// <summary>The counts of an array, and what is as wide.</summary>
    public TerminalServicesStub Counts(params uint[] values)
    {
        foreach (var value in values)
        {
            _ = Is64 ? U64(value) : U32(value);
        }

        return this;
    }

    /// <summary>Unique pointers to something.</summary>
    public TerminalServicesStub Pointers(int count = 1)
    {
        for (var i = 0; i < count; i++)
        {
            Counts(_nextReferent);
            _nextReferent += 4;
        }

        return this;
    }

    public TerminalServicesStub Null() => Counts(0);

    public TerminalServicesStub Id(Guid id) => Align(4).Bytes(id.ToByteArray());

    public TerminalServicesStub Handle(Guid id) => U32(0).Id(id);

    /// <summary>The characters, without a NUL.</summary>
    public TerminalServicesStub Characters(string text) => Align(2).Bytes(Encoding.Unicode.GetBytes(text));

    /// <summary>A buffer of a number of characters.</summary>
    public TerminalServicesStub Room(string text, int length) => Characters(text).Zeros(2 * (length - text.Length));

    /// <summary>A <c>[string]</c>, with its three counts.</summary>
    public TerminalServicesStub String(string text, uint? maximum = null)
    {
        var count = (uint)text.Length + 1;
        return Counts(maximum ?? count, 0, count).Characters(text + '\0');
    }

    /// <summary>These are the parameters of a method.</summary>
    public Parameters<T> Of<T>(NdrParameters<T> parameters) => new(parameters, syntax, ToArray());

    /// <summary>Checks a C structure against its class.</summary>
    /// <param name="decode">Reads it.</param>
    /// <param name="encode">Writes it.</param>
    /// <param name="minimum">The bytes that have to be there, if not all.</param>
    public T Check<T>(Func<byte[], T> decode, Func<T, byte[]> encode, int? minimum = null)
    {
        var bytes = ToArray();
        var decoded = decode(bytes);
        Assert.Equal(Convert.ToHexString(bytes), Convert.ToHexString(encode(decoded)));
        Assert.Equal(bytes, encode(decode([.. bytes, .. new byte[10]])));
        CheckHostile(bytes, b => decode(b.ToArray()), minimum);
        return decoded;
    }

    /// <summary>
    /// A message cut short is malformed. One with a wrong byte decodes to something, or is malformed: nothing else
    /// happens.
    /// </summary>
    private static void CheckHostile(byte[] bytes, Action<ReadOnlyMemory<byte>> decode, int? minimum = null)
    {
        for (var i = 0; i < bytes.Length; i++)
        {
            if (i < (minimum ?? bytes.Length))
            {
                Assert.ThrowsAny<WireFormatException>(() => decode(bytes.AsMemory(0, i)));
            }
            else
            {
                decode(bytes.AsMemory(0, i));
            }

            // Nothing depends on what is inside a text.
            if (i > 200 && bytes[i] == 0 && i % 7 != 0)
            {
                continue;
            }

            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])bytes.Clone();
                changed[i] = value;
                try
                {
                    decode(changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }

    /// <summary>A stub and the method that it is of.</summary>
    public sealed class Parameters<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        /// <summary>
        /// Checks the stub against its message, both ways, then what becomes of it when it is cut short or changed.
        /// </summary>
        public T Check(T message)
        {
            Assert.Equal(Convert.ToHexString(stub), Convert.ToHexString(parameters.Encode(syntax, message)));
            var decoded = parameters.Decode(syntax, stub);
            Assert.Equal(stub, parameters.Encode(syntax, decoded));
            CheckHostile(stub, bytes => parameters.Decode(syntax, bytes));
            return decoded;
        }
    }
}
