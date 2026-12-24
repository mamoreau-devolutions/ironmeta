using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Interfaces.Firewall.FirewallNdr;

namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>The protocol of a rule, with the conditions that only this protocol has.</summary>
public abstract record FirewallProtocol
{
    internal static readonly NdrType<FirewallProtocol> Ndr = new UnionType();

    /// <summary>All protocols.</summary>
    private const ushort AnyNumber = 256;

    private FirewallProtocol()
    {
    }

    /// <summary>The number of the protocol, 256 for all.</summary>
    public abstract ushort Number { get; }

    /// <summary>TCP to these local ports.</summary>
    public static FirewallProtocol TcpTo(params FirewallPortRange[] ports) => new Tcp(new(ports), new());

    /// <summary>UDP to these local ports.</summary>
    public static FirewallProtocol UdpTo(params FirewallPortRange[] ports) => new Udp(new(ports), new());

    /// <summary>All protocols.</summary>
    public sealed record Any : FirewallProtocol
    {
        public override ushort Number => AnyNumber;
    }

    public sealed record Tcp(FirewallPorts Local, FirewallPorts Remote) : FirewallProtocol
    {
        public override ushort Number => 6;
    }

    public sealed record Udp(FirewallPorts Local, FirewallPorts Remote) : FirewallProtocol
    {
        public override ushort Number => 17;
    }

    /// <summary>ICMP. Without types, all of them.</summary>
    public sealed record IcmpV4(FirewallIcmpType[] Types) : FirewallProtocol
    {
        public override ushort Number => 1;
    }

    /// <summary>ICMP for IPv6. Without types, all of them.</summary>
    public sealed record IcmpV6(FirewallIcmpType[] Types) : FirewallProtocol
    {
        public override ushort Number => 58;
    }

    /// <summary>Another protocol, by its number.</summary>
    public sealed record Other(ushort Protocol) : FirewallProtocol
    {
        public override ushort Number => Protocol;
    }

    /// <summary>The union of a rule: a protocol number, then the conditions of this protocol.</summary>
    private sealed class UnionType : NdrType<FirewallProtocol>
    {
        private static readonly NdrType<FirewallIcmpType[]> Types = List(FirewallIcmpType.Ndr);

        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(NdrEncoder encoder, FirewallProtocol value)
        {
            ArgumentNullException.ThrowIfNull(value);
            if (value is Other(1 or 6 or 17 or 58 or >= AnyNumber))
            {
                throw new ArgumentException($"{value.Number} is not another protocol", nameof(value));
            }

            var alignment = Alignment(encoder.Syntax);
            encoder.WriteUInt16(value.Number);
            encoder.AlignNdr64(alignment);
            encoder.WriteUInt16(value.Number);
            encoder.AlignNdr64(alignment);
            switch (value)
            {
                case Tcp(var local, var remote):
                    FirewallPorts.Ndr.EncodeInline(encoder, local);
                    FirewallPorts.Ndr.EncodeInline(encoder, remote);
                    break;
                case Udp(var local, var remote):
                    FirewallPorts.Ndr.EncodeInline(encoder, local);
                    FirewallPorts.Ndr.EncodeInline(encoder, remote);
                    break;
                case IcmpV4(var types):
                    Types.EncodeInline(encoder, types);
                    break;
                case IcmpV6(var types):
                    Types.EncodeInline(encoder, types);
                    break;
            }
        }

        public override void EncodeDeferred(NdrEncoder encoder, FirewallProtocol value)
        {
            switch (value)
            {
                case Tcp(var local, var remote):
                    FirewallPorts.Ndr.EncodeDeferred(encoder, local);
                    FirewallPorts.Ndr.EncodeDeferred(encoder, remote);
                    break;
                case Udp(var local, var remote):
                    FirewallPorts.Ndr.EncodeDeferred(encoder, local);
                    FirewallPorts.Ndr.EncodeDeferred(encoder, remote);
                    break;
                case IcmpV4(var types):
                    Types.EncodeDeferred(encoder, types);
                    break;
                case IcmpV6(var types):
                    Types.EncodeDeferred(encoder, types);
                    break;
            }
        }

        public override FirewallProtocol DecodeInline(NdrDecoder decoder)
        {
            var alignment = Alignment(decoder.Syntax);
            var number = decoder.ReadUInt16();
            decoder.AlignNdr64(alignment);
            var discriminant = decoder.ReadUInt16();
            if (discriminant != number || number > AnyNumber)
            {
                throw new WireFormatException(
                    $"a rule for protocol {number}, with the conditions of protocol {discriminant}");
            }

            decoder.AlignNdr64(alignment);
            return number switch
            {
                6 => new Tcp(FirewallPorts.Ndr.DecodeInline(decoder), FirewallPorts.Ndr.DecodeInline(decoder)),
                17 => new Udp(FirewallPorts.Ndr.DecodeInline(decoder), FirewallPorts.Ndr.DecodeInline(decoder)),
                1 => new IcmpV4(Types.DecodeInline(decoder)),
                58 => new IcmpV6(Types.DecodeInline(decoder)),
                AnyNumber => new Any(),
                _ => new Other(number),
            };
        }

        public override void DecodeDeferred(NdrDecoder decoder, ref FirewallProtocol value)
        {
            switch (value)
            {
                case Tcp(var local, var remote):
                    FirewallPorts.Ndr.DecodeDeferred(decoder, ref local);
                    FirewallPorts.Ndr.DecodeDeferred(decoder, ref remote);
                    break;
                case Udp(var local, var remote):
                    FirewallPorts.Ndr.DecodeDeferred(decoder, ref local);
                    FirewallPorts.Ndr.DecodeDeferred(decoder, ref remote);
                    break;
                case IcmpV4(var types):
                    Types.DecodeDeferred(decoder, ref types);
                    value = new IcmpV4(types);
                    break;
                case IcmpV6(var types):
                    Types.DecodeDeferred(decoder, ref types);
                    value = new IcmpV6(types);
                    break;
            }
        }
    }
}
