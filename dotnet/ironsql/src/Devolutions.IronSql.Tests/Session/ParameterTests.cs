using System.Data;
using System.Data.SqlTypes;
using System.Globalization;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>What parameters are sent as.</summary>
public sealed class ParameterTests
{
    /// <summary>A Japanese one, and one in UTF-8.</summary>
    private static readonly Collation Japanese = new(0x00D0_0411, 0);
    private static readonly Collation Utf8 = new(0x00D0_0409 | (1u << 26), 0);

    private static (string Type, SqlValue Value) Sent(SqlParameter parameter, Collation? collation = null)
    {
        var sent = parameter.ToRpc(collation ?? Collation.Default);
        return (RpcCall.Declare([sent]).Split(' ', 2)[1], ((ParamValue.Scalar)sent.Value).Value);
    }

    /// <summary>A precision alone does not make a whole number of the value: the scale is that of the value.</summary>
    [Fact]
    public void Keeps_the_decimals_of_a_value_that_has_only_a_precision()
    {
        var (type, value) = Sent(new SqlParameter("@p", 1.55m) { Precision = 10 });
        Assert.Equal("decimal(10,2)", type);
        Assert.Equal("1.55", value.AsDecimal().ToString());
        Assert.Equal("decimal(10,0)", Sent(new SqlParameter("@p", 3m) { Precision = 10 }).Type);
        Assert.Equal("decimal(10,1)", Sent(new SqlParameter("@p", 1.55m) { Precision = 10, Scale = 1 }).Type);
    }

    /// <summary>The digits that a scale has no place for are rounded, even when there are more than .NET counts.</summary>
    [Fact]
    public void Rounds_decimals_of_any_length()
    {
        var number = SqlDecimal.Parse("12345678901234567890.123456789012345678");
        var parameter = new SqlParameter("@p", number) { Precision = 38, Scale = 2 };
        Assert.Equal("12345678901234567890.12", Sent(parameter).Value.AsDecimal().ToString());
        parameter.Value = SqlDecimal.Parse("-12345678901234567890.125456789012345678");
        Assert.Equal("-12345678901234567890.13", Sent(parameter).Value.AsDecimal().ToString());
    }

    /// <summary>The size of a <c>varchar</c> is in bytes: with that of the text, the server would cut it.</summary>
    [Fact]
    public void Makes_room_for_characters_of_several_bytes()
    {
        SqlParameter Text(string text, int size = 0, SqlDbType type = SqlDbType.VarChar) =>
            new("@p", type) { Value = text, Size = size };

        Assert.Equal("varchar(6)", Sent(Text("日本語"), Japanese).Type);
        Assert.Equal("varchar(9)", Sent(Text("日本語"), Utf8).Type);
        Assert.Equal("char(9)", Sent(Text("日本語", type: SqlDbType.Char), Utf8).Type);
        Assert.Equal("varchar(9)", Sent(Text("日本語", 3), Utf8).Type);
        Assert.Equal("varchar(20)", Sent(Text("日本語", 20), Utf8).Type);
        Assert.Equal("varchar(max)", Sent(Text(new string('é', 5000)), Utf8).Type);
        Assert.Equal("varchar(3)", Sent(Text("été")).Type);
    }

    [Fact]
    public void Reads_amounts_with_their_currency()
    {
        var culture = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
            foreach (var (text, amount) in new[] { ("$1,234.50", 1234.50m), ("($2.25)", -2.25m), ("3", 3m) })
            {
                var parameter = new SqlParameter("@p", SqlDbType.Money) { Value = text };
                Assert.Equal(amount, Sent(parameter).Value.AsDecimal().ToDecimal());
            }
        }
        finally
        {
            CultureInfo.CurrentCulture = culture;
        }
    }
}
