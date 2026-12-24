using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Pdu;

public sealed class ClrTextTests
{
    /// <summary>Values of SQL Server 2022, with what their <c>ToString()</c> gave there.</summary>
    internal static readonly (string TypeName, byte[] Value, string Text)[] Samples =
    [
        .. File.ReadLines(Path.Combine(AppContext.BaseDirectory, "Data", "clr_text.txt"))
            .Select(line => line.Split('|', 3))
            .Select(parts => (parts[0], Convert.FromHexString(parts[1]), parts[2])),
    ];

    [Fact]
    public void Text_is_that_of_the_server()
    {
        foreach (var (typeName, value, text) in Samples)
        {
            Assert.Equal(text, ClrText.Read(typeName, value));
        }

        Assert.Null(ClrText.Read("mine", [1]));
    }

    /// <summary>A value cut or changed anywhere is an error or some text.</summary>
    [Fact]
    public void Damaged_values_are_errors()
    {
        foreach (var (typeName, value, _) in Samples)
        {
            for (var at = 0; at < value.Length; at++)
            {
                if (typeName != "hierarchyid")
                {
                    Assert.ThrowsAny<WireFormatException>(() => ClrText.Read(typeName, value.AsSpan(0, at)));
                }

                foreach (var flip in new byte[] { 0x01, 0x80, 0xFF })
                {
                    var changed = value.ToArray();
                    changed[at] ^= flip;
                    try
                    {
                        ClrText.Read(typeName, changed);
                    }
                    catch (WireFormatException)
                    {
                        // As it should.
                    }
                }
            }
        }

        foreach (var value in new byte[][] { [0x01], [0x60], [0x3F] })
        {
            Assert.Throws<WireFormatException>(() => ClrText.Read("hierarchyid", value));
        }
    }
}
