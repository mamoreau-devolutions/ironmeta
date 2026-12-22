using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Ndr;

/// <summary>The type of a union's discriminant (<c>switch_type</c>).</summary>
public enum NdrDiscriminant
{
    UInt8,
    UInt16,
    UInt32,

    /// <summary>An enumeration: 16 bits in NDR, 32 bits in NDR64.</summary>
    Enum,
}

/// <summary>
/// A non-encapsulated union: <typeparamref name="T"/> is an abstract class with one derived class per arm (see
/// <see cref="NdrType.Union"/>). Unknown discriminants fail to decode.
/// </summary>
public sealed class NdrUnion<T> : NdrType<T>
    where T : class
{
    private readonly NdrDiscriminant _discriminant;
    private readonly List<ArmBase> _arms = [];

    internal NdrUnion(NdrDiscriminant discriminant) => _discriminant = discriminant;

    /// <summary>Adds the arm that <paramref name="discriminant"/> selects.</summary>
    public NdrUnion<T> Arm<TArm, TValue>(
        uint discriminant, NdrType<TValue> type, Func<TArm, TValue> get, Func<TValue, TArm> create)
        where TArm : class, T
    {
        _arms.Add(new ArmOf<TArm, TValue>(discriminant, type, get, create));
        return this;
    }

    /// <summary>Adds an arm without a member.</summary>
    public NdrUnion<T> Empty<TArm>(uint discriminant, Func<TArm> create)
        where TArm : class, T
    {
        _arms.Add(new ArmOf<TArm, byte>(discriminant, NoMember.Instance, _ => 0, _ => create()));
        return this;
    }

    /// <summary>The discriminant that selects the arm of <paramref name="value"/>.</summary>
    public uint DiscriminantOf(T value) => FindArm(value).Discriminant;

    public override int Alignment(NdrSyntax syntax) => Math.Max(DiscriminantSize(syntax), ArmsAlignment(syntax));

    public override void EncodeInline(NdrEncoder encoder, T value)
    {
        var arm = FindArm(value);
        encoder.AlignNdr64(Alignment(encoder.Syntax));
        switch (_discriminant)
        {
            case NdrDiscriminant.UInt8:
                encoder.WriteByte(checked((byte)arm.Discriminant));
                break;
            case NdrDiscriminant.UInt16:
                encoder.WriteUInt16(checked((ushort)arm.Discriminant));
                break;
            case NdrDiscriminant.Enum:
                encoder.WriteEnum(checked((ushort)arm.Discriminant));
                break;
            default:
                encoder.WriteUInt32(arm.Discriminant);
                break;
        }

        encoder.AlignNdr64(ArmsAlignment(encoder.Syntax));
        arm.EncodeInline(encoder, value);
    }

    public override void EncodeDeferred(NdrEncoder encoder, T value) => FindArm(value).EncodeDeferred(encoder, value);

    public override T DecodeInline(NdrDecoder decoder)
    {
        decoder.AlignNdr64(Alignment(decoder.Syntax));
        var discriminant = _discriminant switch
        {
            NdrDiscriminant.UInt8 => decoder.ReadByte(),
            NdrDiscriminant.UInt16 => decoder.ReadUInt16(),
            NdrDiscriminant.Enum => decoder.ReadEnum(),
            _ => decoder.ReadUInt32(),
        };
        decoder.AlignNdr64(ArmsAlignment(decoder.Syntax));
        foreach (var arm in _arms)
        {
            if (arm.Discriminant == discriminant)
            {
                return arm.DecodeInline(decoder);
            }
        }

        throw new WireFormatException($"{typeof(T).Name}: unknown arm {discriminant}");
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T value) =>
        FindArm(value).DecodeDeferred(decoder, ref value);

    private int DiscriminantSize(NdrSyntax syntax) => _discriminant switch
    {
        NdrDiscriminant.UInt8 => 1,
        NdrDiscriminant.UInt16 => 2,
        NdrDiscriminant.Enum => syntax.EnumSize(),
        _ => 4,
    };

    private int ArmsAlignment(NdrSyntax syntax)
    {
        var largest = 1;
        foreach (var arm in _arms)
        {
            largest = Math.Max(largest, arm.Alignment(syntax));
        }

        return largest;
    }

    private ArmBase FindArm(T value)
    {
        ArgumentNullException.ThrowIfNull(value);
        foreach (var arm in _arms)
        {
            if (arm.Matches(value))
            {
                return arm;
            }
        }

        throw new ArgumentException($"{value.GetType()} is not an arm of {typeof(T)}", nameof(value));
    }

    private abstract class ArmBase(uint discriminant)
    {
        public uint Discriminant => discriminant;

        public abstract bool Matches(T value);

        public abstract int Alignment(NdrSyntax syntax);

        public abstract void EncodeInline(NdrEncoder encoder, T value);

        public abstract void EncodeDeferred(NdrEncoder encoder, T value);

        public abstract T DecodeInline(NdrDecoder decoder);

        public abstract void DecodeDeferred(NdrDecoder decoder, ref T value);
    }

    private sealed class ArmOf<TArm, TValue>(
        uint discriminant, NdrType<TValue> type, Func<TArm, TValue> get, Func<TValue, TArm> create)
        : ArmBase(discriminant)
        where TArm : class, T
    {
        public override bool Matches(T value) => value is TArm;

        public override int Alignment(NdrSyntax syntax) => type.Alignment(syntax);

        public override void EncodeInline(NdrEncoder encoder, T value) => type.EncodeInline(encoder, get((TArm)value));

        public override void EncodeDeferred(NdrEncoder encoder, T value) =>
            type.EncodeDeferred(encoder, get((TArm)value));

        public override T DecodeInline(NdrDecoder decoder) => create(type.DecodeInline(decoder));

        public override void DecodeDeferred(NdrDecoder decoder, ref T value)
        {
            var member = get((TArm)value);
            type.DecodeDeferred(decoder, ref member);
            value = create(member);
        }
    }

    private sealed class NoMember : NdrType<byte>
    {
        public static readonly NoMember Instance = new();

        public override int Alignment(NdrSyntax syntax) => 1;

        public override void EncodeInline(NdrEncoder encoder, byte value)
        {
        }

        public override byte DecodeInline(NdrDecoder decoder) => 0;
    }
}
