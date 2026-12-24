using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>The text of the CLR types of SQL Server, as their <c>ToString()</c> gives it on the server ([MS-SSCLRT]).</summary>
public static class ClrText
{
    private const byte Point = 1;
    private const byte LineString = 2;
    private const byte Polygon = 3;
    private const byte MultiPoint = 4;
    private const byte Collection = 7;
    private const byte CurvePolygon = 10;
    private const byte FullGlobe = 11;

    private static readonly string[] Names =
    [
        "POINT", "LINESTRING", "POLYGON", "MULTIPOINT", "MULTILINESTRING", "MULTIPOLYGON", "GEOMETRYCOLLECTION",
        "CIRCULARSTRING", "COMPOUNDCURVE", "CURVEPOLYGON", "FULLGLOBE",
    ];

    /// <summary>
    /// The encodings of the numbers of a path: the prefix, the least value, and the bits that follow, where <c>x</c> is one
    /// of the value, and the others are constant.
    /// </summary>
    private static readonly (string Prefix, long Least, string Bits)[] Patterns =
    [
        ("000100", -281_479_271_682_120, "xxxxxxxxxxxxxx0xxxxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx"),
        ("000101", -4_294_971_464, "xxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx"),
        ("000110", -4168, "xxxxx0xxx0x1xxx"),
        ("0010", -72, "xx0x1xxx"),
        ("00111", -8, "xxx"),
        ("01", 0, "xx"),
        ("100", 4, "xx"),
        ("101", 8, "xxx"),
        ("110", 16, "xx0x1xxx"),
        ("1110", 80, "xxx0xxx0x1xxx"),
        ("11110", 1104, "xxxxx0xxx0x1xxx"),
        ("111110", 5200, "xxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx"),
        ("111111", 4_294_972_496, "xxxxxxxxxxxxxx0xxxxxxxxxxxxxxxxxxxxx0xxxxxx0xxx0x1xxx"),
    ];

    private enum FigureKind : byte
    {
        Lines,
        Arcs,
        Segments,
    }

    /// <summary>
    /// The text of a <c>geometry</c>, <c>geography</c> or <c>hierarchyid</c> value, such as <c>POINT (1 2)</c> or
    /// <c>/1/3/</c>; null for any other type, whose format only its assembly knows. Coordinates below 1E-13 or above 1E+30
    /// may differ from the server's in their 17th digit: a few of the server's are not exact.
    /// </summary>
    /// <param name="typeName"><see cref="UdtInfo.TypeName"/>.</param>
    /// <exception cref="WireFormatException">The value is malformed.</exception>
    public static string? Read(string typeName, ReadOnlySpan<byte> value)
    {
        ArgumentNullException.ThrowIfNull(typeName);
        return typeName.ToLowerInvariant() switch
        {
            "geometry" => new Spatial(value, geography: false).ToString(),
            "geography" => new Spatial(value, geography: true).ToString(),
            "hierarchyid" => ReadPath(value),
            _ => null,
        };
    }

    private static string ReadPath(ReadOnlySpan<byte> value)
    {
        // Zeros fill the last byte: every number has a bit set.
        var end = value.Length * 8;
        while (end > 0 && !Bit(value, end - 1))
        {
            end--;
        }

        var text = new StringBuilder("/");
        var at = 0;
        while (at < end)
        {
            var (prefix, number, bits) = Find(value, at);
            at += prefix.Length;
            var offset = 0L;
            foreach (var expected in bits)
            {
                var bit = Bit(value, at++);
                if (expected == 'x')
                {
                    offset = (offset << 1) | (bit ? 1L : 0);
                }
                else if (bit != (expected == '1'))
                {
                    throw NoPath();
                }
            }

            // A number followed by a dot is stored as the next one.
            var last = Bit(value, at++);
            if (at > end)
            {
                throw NoPath();
            }

            text.Append(CultureInfo.InvariantCulture, $"{number + offset - (last ? 0 : 1)}{(last ? '/' : '.')}");
        }

        return text[^1] == '/' ? text.ToString() : throw NoPath();
    }

    private static (string Prefix, long Least, string Bits) Find(ReadOnlySpan<byte> value, int at)
    {
        foreach (var pattern in Patterns)
        {
            var matches = true;
            for (var i = 0; i < pattern.Prefix.Length && matches; i++)
            {
                matches = Bit(value, at + i) == (pattern.Prefix[i] == '1');
            }

            if (matches)
            {
                return pattern;
            }
        }

        throw NoPath();
    }

    private static bool Bit(ReadOnlySpan<byte> value, int at) =>
        at / 8 < value.Length && (value[at / 8] & (0x80 >> (at % 8))) != 0;

    private static WireFormatException NoPath() => new("hierarchyid: not a sequence of numbers");

    private static WireFormatException Invalid(string what) => new($"spatial value: {what}");

    /// <summary>Writes a number as .NET Framework does ("R"): 15 digits when they are enough, else 17.</summary>
    private static void Append(StringBuilder text, double value)
    {
        if (value == 0)
        {
            // Also for -0.
            text.Append('0');
            return;
        }

        var number = value.ToString("G15", CultureInfo.InvariantCulture);
        text.Append(double.Parse(number, CultureInfo.InvariantCulture).Equals(value)
            ? number
            : value.ToString("G17", CultureInfo.InvariantCulture));
    }

    private readonly record struct Figure(FigureKind Kind, Range Points);

    private readonly record struct Shape(int Parent, Range Figures, byte Kind);

    /// <summary>A decoded <c>geometry</c> or <c>geography</c>.</summary>
    private sealed class Spatial
    {
        private readonly double[] _points;
        private readonly double[] _z;
        private readonly double[] _m;
        private readonly Figure[] _figures;
        private readonly Shape[] _shapes;
        private readonly byte[] _segments = [];
        private readonly StringBuilder _text = new();
        private int _segment;

        public Spatial(ReadOnlySpan<byte> value, bool geography)
        {
            var reader = new WireReader(value);
            reader.Skip(sizeof(int)); // The SRID.
            var version = reader.ReadByte();
            if (version is not (1 or 2))
            {
                throw Invalid("unknown version");
            }

            var properties = reader.ReadByte();
            var single = (properties & 0x18) switch
            {
                0 => 0,
                0x08 => Point,
                0x10 => LineString,
                _ => throw Invalid("both a point and a line"),
            };

            // A point has one point, and a line two.
            var count = single != 0 ? single : Count(ref reader, 16);
            _points = Doubles(ref reader, count * 2);
            if (geography)
            {
                // The latitude comes first, but not in the text.
                for (var i = 0; i < _points.Length; i += 2)
                {
                    (_points[i], _points[i + 1]) = (_points[i + 1], _points[i]);
                }
            }

            _z = Doubles(ref reader, (properties & 0x01) != 0 ? count : 0);
            _m = Doubles(ref reader, (properties & 0x02) != 0 ? count : 0);
            if (single != 0)
            {
                _figures = [new Figure(FigureKind.Lines, ..count)];
                _shapes = [new Shape(-1, ..1, (byte)single)];
            }
            else
            {
                _figures = ReadFigures(ref reader, version, count);
                _shapes = ReadShapes(ref reader, _figures.Length);
                if (!reader.IsEmpty)
                {
                    _segments = reader.ReadBytes(Count(ref reader, 1)).ToArray();
                }
            }

            reader.EnsureEnd();
        }

        public override string ToString()
        {
            _text.Clear();
            _segment = 0;

            // The shapes around the current one, each with whether it already has a part.
            var open = new Stack<(int Index, bool HasParts)>();
            for (var index = 0; index < _shapes.Length; index++)
            {
                var shape = _shapes[index];
                while (open.Count != 0 && open.Peek().Index != shape.Parent)
                {
                    _text.Append(open.Pop().HasParts ? ")" : "EMPTY");
                }

                var named = true;
                if (open.TryPop(out var around))
                {
                    _text.Append(around.HasParts ? ", " : "(");
                    open.Push((around.Index, true));
                    named = _shapes[around.Index].Kind == Collection;
                }
                else if (index != 0 || shape.Parent >= 0)
                {
                    throw Invalid("a shape without a parent");
                }

                if (named)
                {
                    _text.Append(shape.Kind is >= Point and <= FullGlobe ? Names[shape.Kind - 1] : throw Invalid("unknown shape"));
                    if (shape.Kind == FullGlobe)
                    {
                        continue;
                    }

                    _text.Append(' ');
                }

                if (shape.Kind is >= MultiPoint and <= Collection)
                {
                    open.Push((index, false));
                }
                else
                {
                    AppendShape(shape);
                }
            }

            while (open.TryPop(out var last))
            {
                _text.Append(last.HasParts ? ")" : "EMPTY");
            }

            return _text.ToString();
        }

        private static double[] Doubles(ref WireReader reader, int count)
        {
            var bytes = reader.ReadBytes(count * sizeof(double));
            var values = new double[count];
            for (var i = 0; i < count; i++)
            {
                values[i] = BinaryPrimitives.ReadDoubleLittleEndian(bytes[(i * sizeof(double))..]);
            }

            return values;
        }

        /// <summary>Reads a count of items of <paramref name="size"/> bytes, which must be there.</summary>
        private static int Count(ref WireReader reader, int size)
        {
            var count = reader.ReadUInt32LittleEndian();
            return count <= reader.Remaining / size ? (int)count : throw Invalid("a count of more than it holds");
        }

        private static Figure[] ReadFigures(ref WireReader reader, byte version, int points)
        {
            var figures = new Figure[Count(ref reader, 5)];
            var starts = new int[figures.Length];
            for (var i = 0; i < figures.Length; i++)
            {
                // In version 1, 2 is an exterior ring.
                var kind = (version, reader.ReadByte()) switch
                {
                    (1, <= 2) or (_, <= 1) => FigureKind.Lines,
                    (2, 2) => FigureKind.Arcs,
                    (2, 3) => FigureKind.Segments,
                    _ => throw Invalid("unknown figure"),
                };
                figures[i] = new Figure(kind, default);
                starts[i] = reader.ReadInt32LittleEndian();
            }

            var ranges = Ranges(starts, points);
            for (var i = 0; i < figures.Length; i++)
            {
                figures[i] = figures[i] with { Points = ranges[i] };
            }

            return figures;
        }

        private static Shape[] ReadShapes(ref WireReader reader, int figures)
        {
            var shapes = new Shape[Count(ref reader, 9)];
            var starts = new int[shapes.Length];
            for (var i = 0; i < shapes.Length; i++)
            {
                var parent = reader.ReadInt32LittleEndian();
                starts[i] = reader.ReadInt32LittleEndian();
                shapes[i] = new Shape(parent, default, reader.ReadByte());
            }

            var ranges = Ranges(starts, figures);
            for (var i = 0; i < shapes.Length; i++)
            {
                shapes[i] = shapes[i] with { Figures = ranges[i] };
            }

            return shapes;
        }

        /// <summary>
        /// Turns the starts of items into ranges that end where the next one starts, or at <paramref name="end"/>. -1 is an
        /// empty item.
        /// </summary>
        private static Range[] Ranges(int[] starts, int end)
        {
            var ranges = new Range[starts.Length];
            for (var i = starts.Length - 1; i >= 0; i--)
            {
                var start = starts[i] == -1 ? end : starts[i];
                ranges[i] = start >= 0 && start <= end ? start..end : throw Invalid("offsets out of order");
                end = start;
            }

            return ranges;
        }

        /// <summary>The figures of a shape that is not made of others.</summary>
        private void AppendShape(Shape shape)
        {
            var figures = _figures.AsSpan(shape.Figures);
            var polygon = shape.Kind is Polygon or CurvePolygon;
            if (figures.IsEmpty)
            {
                _text.Append("EMPTY");
                return;
            }

            if (!polygon && figures.Length != 1)
            {
                throw Invalid("a shape of more than one figure");
            }

            _text.Append(polygon ? "(" : "");
            for (var i = 0; i < figures.Length; i++)
            {
                var figure = figures[i];
                _text.Append(i == 0 ? "" : ", ");
                if (polygon)
                {
                    // The name of a ring that is not made of lines.
                    _text.Append(figure.Kind switch
                    {
                        FigureKind.Arcs => "CIRCULARSTRING ",
                        FigureKind.Segments => "COMPOUNDCURVE ",
                        _ => "",
                    });
                }

                if (figure.Kind == FigureKind.Segments)
                {
                    AppendSegments(figure.Points.Start.Value, figure.Points.End.Value);
                }
                else
                {
                    AppendPoints(figure.Points.Start.Value, figure.Points.End.Value);
                }
            }

            _text.Append(polygon ? ")" : "");
        }

        /// <summary>A compound curve: runs of lines and of arcs, each from the last point of the one before.</summary>
        private void AppendSegments(int start, int end)
        {
            _text.Append('(');
            var at = start;
            bool? run = null;
            while (at + 1 < end)
            {
                // 0 and 1 are a line and an arc, 2 and 3 the same at the start of a run.
                var segment = _segment < _segments.Length ? _segments[_segment++] : byte.MaxValue;
                if (segment > 3)
                {
                    throw Invalid("a segment that is missing or unknown");
                }

                var arc = (segment & 1) != 0;
                if (segment >= 2 || run != arc)
                {
                    if (run is not null)
                    {
                        AppendPoints(start, at + 1);
                        _text.Append(", ");
                    }

                    _text.Append(arc ? "CIRCULARSTRING " : "");
                    run = arc;
                    start = at;
                }

                at += arc ? 2 : 1;
            }

            if (run is null || at + 1 != end)
            {
                throw Invalid("a segment that does not end with its figure");
            }

            AppendPoints(start, end);
            _text.Append(')');
        }

        private void AppendPoints(int start, int end)
        {
            _text.Append('(');
            for (var i = start; i < end; i++)
            {
                _text.Append(i == start ? "" : ", ");
                Append(_text, _points[i * 2]);
                _text.Append(' ');
                Append(_text, _points[(i * 2) + 1]);
                var (z, m) = (_z.Length == 0 ? double.NaN : _z[i], _m.Length == 0 ? double.NaN : _m[i]);
                if (!double.IsNaN(z))
                {
                    _text.Append(' ');
                    Append(_text, z);
                }
                else if (!double.IsNaN(m))
                {
                    _text.Append(" NULL");
                }

                if (!double.IsNaN(m))
                {
                    _text.Append(' ');
                    Append(_text, m);
                }
            }

            _text.Append(')');
        }
    }
}
