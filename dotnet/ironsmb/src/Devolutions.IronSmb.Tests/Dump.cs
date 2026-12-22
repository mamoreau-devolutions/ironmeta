using System.Collections;
using System.Reflection;
using System.Text;

namespace Devolutions.IronSmb.Tests;

/// <summary>
/// Compares messages by value: records that hold memory or lists compare those by reference, so their public properties
/// are written out as text.
/// </summary>
internal static class Dump
{
    public static void AssertEqual<T>(T expected, T actual) => Assert.Equal(Of(expected), Of(actual));

    public static string Of(object? value)
    {
        var text = new StringBuilder();
        Write(text, value, 0);
        return text.ToString();
    }

    private static void Write(StringBuilder text, object? value, int depth)
    {
        Assert.True(depth < 16);
        switch (value)
        {
            case null:
                text.Append("null");
                break;
            case ReadOnlyMemory<byte> memory:
                text.Append(Convert.ToHexString(memory.Span));
                break;
            case byte[] bytes:
                text.Append(Convert.ToHexString(bytes));
                break;
            case string or Enum or Guid or UInt128 or System.Net.IPEndPoint:
                text.Append('"').Append(value).Append('"');
                break;
            case IEnumerable list:
                text.Append('[');
                foreach (var item in list)
                {
                    Write(text, item, depth + 1);
                    text.Append(", ");
                }

                text.Append(']');
                break;
            default:
                if (value.GetType().IsPrimitive)
                {
                    text.Append(value);
                    break;
                }

                text.Append(value.GetType().Name).Append(" { ");
                foreach (var property in value.GetType().GetProperties(BindingFlags.Public | BindingFlags.Instance))
                {
                    text.Append(property.Name).Append(" = ");
                    Write(text, property.GetValue(value), depth + 1);
                    text.AppendLine();
                }

                text.Append('}');
                break;
        }
    }
}
