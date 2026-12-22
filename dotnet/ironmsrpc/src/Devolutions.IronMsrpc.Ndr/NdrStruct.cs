namespace Devolutions.IronMsrpc.Ndr;

/// <summary>A structure, described member by member in declaration order (see <see cref="NdrType.Struct"/>).</summary>
public sealed class NdrStruct<T> : NdrType<T>
    where T : class
{
    private readonly Func<T> _create;
    private readonly List<Member> _members = [];
    private readonly int[] _alignments = new int[2];
    private bool _isConformant;

    internal NdrStruct(Func<T> create) => _create = create;

    public override bool IsConformant => _isConformant;

    /// <summary>
    /// Adds a member. The last one may be a conformant array (or another structure ending with one): its maximum count is
    /// then written in front of the outermost structure.
    /// </summary>
    public NdrStruct<T> Field<TMember>(NdrType<TMember> type, Func<T, TMember> get, Action<T, TMember> set)
    {
        if (_isConformant)
        {
            throw new InvalidOperationException($"{typeof(T)} has a member after its conformant array");
        }

        _members.Add(new Member<TMember>(type, get, set));
        _isConformant = type.IsConformant;
        return this;
    }

    public override int Alignment(NdrSyntax syntax)
    {
        ref var alignment = ref _alignments[(int)syntax];
        if (alignment == 0)
        {
            var largest = 1;
            foreach (var member in _members)
            {
                largest = Math.Max(largest, member.Alignment(syntax));
            }

            alignment = largest;
        }

        return alignment;
    }

    public override void EncodeConformance(NdrEncoder encoder, T value)
    {
        if (_isConformant)
        {
            _members[^1].EncodeConformance(encoder, value);
        }
    }

    public override void EncodeInline(NdrEncoder encoder, T value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var alignment = Alignment(encoder.Syntax);
        encoder.Align(alignment);
        for (var i = 0; i < _members.Count; i++)
        {
            if (_isConformant && i == _members.Count - 1)
            {
                encoder.AlignNdr64(alignment);
            }

            _members[i].EncodeInline(encoder, value);
        }

        if (!_isConformant)
        {
            encoder.AlignNdr64(alignment);
        }
    }

    public override void EncodeDeferred(NdrEncoder encoder, T value)
    {
        foreach (var member in _members)
        {
            member.EncodeDeferred(encoder, value);
        }
    }

    public override void DecodeConformance(NdrDecoder decoder)
    {
        if (_isConformant)
        {
            _members[^1].DecodeConformance(decoder);
        }
    }

    public override T DecodeInline(NdrDecoder decoder)
    {
        var value = _create();
        var alignment = Alignment(decoder.Syntax);
        decoder.Align(alignment);
        for (var i = 0; i < _members.Count; i++)
        {
            if (_isConformant && i == _members.Count - 1)
            {
                decoder.AlignNdr64(alignment);
            }

            _members[i].DecodeInline(decoder, value);
        }

        if (!_isConformant)
        {
            decoder.AlignNdr64(alignment);
        }

        return value;
    }

    public override void DecodeDeferred(NdrDecoder decoder, ref T value)
    {
        foreach (var member in _members)
        {
            member.DecodeDeferred(decoder, value);
        }
    }

    private abstract class Member
    {
        public abstract int Alignment(NdrSyntax syntax);

        public abstract void EncodeConformance(NdrEncoder encoder, T owner);

        public abstract void EncodeInline(NdrEncoder encoder, T owner);

        public abstract void EncodeDeferred(NdrEncoder encoder, T owner);

        public abstract void DecodeConformance(NdrDecoder decoder);

        public abstract void DecodeInline(NdrDecoder decoder, T owner);

        public abstract void DecodeDeferred(NdrDecoder decoder, T owner);
    }

    private sealed class Member<TMember>(NdrType<TMember> type, Func<T, TMember> get, Action<T, TMember> set) : Member
    {
        public override int Alignment(NdrSyntax syntax) => type.Alignment(syntax);

        public override void EncodeConformance(NdrEncoder encoder, T owner) =>
            type.EncodeConformance(encoder, get(owner));

        public override void EncodeInline(NdrEncoder encoder, T owner) => type.EncodeInline(encoder, get(owner));

        public override void EncodeDeferred(NdrEncoder encoder, T owner) => type.EncodeDeferred(encoder, get(owner));

        public override void DecodeConformance(NdrDecoder decoder) => type.DecodeConformance(decoder);

        public override void DecodeInline(NdrDecoder decoder, T owner) => set(owner, type.DecodeInline(decoder));

        public override void DecodeDeferred(NdrDecoder decoder, T owner)
        {
            var value = get(owner);
            type.DecodeDeferred(decoder, ref value);
            set(owner, value);
        }
    }
}
