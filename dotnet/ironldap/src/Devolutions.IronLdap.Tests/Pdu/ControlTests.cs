using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Pdu;

public class ControlTests
{
    /// <summary>Encodes a control and reads it back; returns the encoded value.</summary>
    private static byte[]? RoundTrip<T>(T value)
        where T : class, IControlValue<T>
    {
        var writer = new BerWriter();
        var control = Control.Create(value, criticality: true);
        control.Encode(writer);
        var reader = new BerReader(writer.WrittenSpan);
        var decoded = Control.Decode(ref reader);
        Assert.Equal(T.Oid, decoded.ControlType);
        Assert.True(decoded.Criticality);
        Assert.Equal(control.ControlValue, decoded.ControlValue);
        Assert.Equal(control.ControlValue, decoded.ValueAs<T>()!.EncodeValue());
        return control.ControlValue;
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal));

    [Fact]
    public void ControlEncoding()
    {
        // Paged results with a page size of 1000 and an empty cookie, non-critical.
        var writer = new BerWriter();
        Control.Create(PagedResults.FirstPage(1000)).Encode(writer);
        Assert.Equal(
            [0x30, 0x22, 0x04, 0x16, .. "1.2.840.113556.1.4.319"u8, .. Hex("04 08 30 06 02 02 03 E8 04 00")],
            writer.ToArray());

        // Criticality TRUE and no value.
        writer.Clear();
        Control.Create(new ManageDsaIt(), true).Encode(writer);
        Assert.Equal([0x01, 0x01, 0xFF], writer.ToArray()[^3..]);
    }

    [Fact]
    public void StandardControls()
    {
        RoundTrip(new PagedResults(500, [1, 2, 3]));
        RoundTrip(new ManageDsaIt());
        RoundTrip(new SortRequest(new SortKey("cn"), new SortKey("sn", "1.2.840.113556.1.4.1499", true)));
        RoundTrip(new SortResponse(ResultCode.UnwillingToPerform, "cn"));
        RoundTrip(new VlvRequest(0, 9, new VlvTarget.ByOffset(1, 0)));
        RoundTrip(new VlvRequest(2, 2, new VlvTarget.GreaterThanOrEqual("m"u8.ToArray()), [9]));
        RoundTrip(new VlvResponse(1, 42, ResultCode.Success, [1, 2]));
        RoundTrip(new ProxiedAuthorization("dn:CN=Admin,DC=example,DC=com"));
        RoundTrip(new Assertion(Filter.Equal("cn", "x")));
    }

    [Fact]
    public void Lookup()
    {
        Control[] controls = [Control.Create(new ManageDsaIt()), Control.Create(PagedResults.FirstPage(10))];
        Assert.Equal(10, controls.Find<PagedResults>()!.Size);
        Assert.Null(controls.Find<SortResponse>());
        Assert.Throws<LdapFormatException>(() => controls.Concat(controls).Find<PagedResults>());
        Assert.Null(controls.Concat(controls).Find<SortResponse>());
        Assert.Null(controls[0].ValueAs<PagedResults>());
        Assert.False(PagedResults.FirstPage(1).HasMore);

        // Values that do not decode: malformed rather than incomplete, and missing.
        var bad = new Control(ControlOids.PagedResults, false, [0x30, 0x05, 0x02]);
        Assert.False(Assert.Throws<LdapFormatException>(() => bad.ValueAs<PagedResults>()).IsIncomplete);
        Assert.Throws<LdapFormatException>(() => new Control(ControlOids.PagedResults).ValueAs<PagedResults>());
    }

    [Fact]
    public void KnownActiveDirectoryValues()
    {
        Assert.Equal(
            Hex("30 03 02 01 07"),
            RoundTrip(new SdFlags(SecurityInformation.Owner | SecurityInformation.Group | SecurityInformation.Dacl)));

        // The high bit is a four-byte negative INTEGER, as Windows sends it.
        var flags = DirSyncFlags.IncrementalValues | DirSyncFlags.ObjectSecurity;
        Assert.Equal(
            Hex("30 0D 02 04 80 00 00 01 02 03 10 00 00 04 00"),
            RoundTrip(new DirSyncRequest(new DirSyncRequestValue(flags, 0x0010_0000, []))));
        Assert.Null(RoundTrip(new ShowDeleted()));
        Assert.Empty(RoundTrip(new DomainScope())!);
        Assert.Equal(Hex("30 03 02 01 01"), RoundTrip(new ExtendedDn(ExtendedDnFormat.String)));
        Assert.Null(RoundTrip(new ExtendedDn((ExtendedDnFormat?)null)));
        Assert.Equal(Hex("30 09 02 01 00 04 04 67 00 63 00"), RoundTrip(new VerifyName("gc")));
        Assert.Equal("S-1-5-32-544"u8.ToArray(), RoundTrip(new SetOwner("S-1-5-32-544")));
        Assert.Equal([5, 0, 0, 0], RoundTrip(new GetStats(GetStatsFlags.Stats | GetStatsFlags.ExtendedFormat)));
        Assert.Equal(Hex("30 03 01 01 FF"), SearchHint.RequireSortIndex(true).HintValue);
        Assert.Equal(Hex("30 03 02 01 32"), SearchHint.SoftSizeLimit(50).HintValue);
    }

    [Fact]
    public void ActiveDirectoryControls()
    {
        RoundTrip(new ShowRecycled());
        RoundTrip(new ShowDeactivatedLink());
        RoundTrip(new LazyCommit());
        RoundTrip(new TreeDelete());
        RoundTrip(new Notification());
        RoundTrip(new PermissiveModify());
        RoundTrip(new ShutdownNotify());
        RoundTrip(new ForceUpdate());
        RoundTrip(new RangeRetrievalNoErr());
        RoundTrip(new RodcDcpromo());
        RoundTrip(new BypassQuota());
        RoundTrip(new LinkTtl());
        RoundTrip(new ThreadTraceOverride());
        RoundTrip(new UpdateStats());
        RoundTrip(new SearchOptions(SearchOptionsFlags.PhantomRoot));
        RoundTrip(new DirSyncExRequest(new DirSyncRequestValue(DirSyncFlags.AncestorsFirstOrder, 1, [1, 2, 3])));
        RoundTrip(new DirSyncResponse(true, [4, 5]));
        RoundTrip(new GetStats((GetStatsFlags?)null));
        RoundTrip(new GetStatsResponse(
            [new Stat { Tag = 1, Number = 3 }, new Stat { Tag = 9, Text = "(objectClass=*)"u8.ToArray() }]));
        RoundTrip(new GetStatsResponse(
            [
                new Stat { Name = "threadCount", Number = 1 },
                new Stat { Name = "filter", Text = " (objectClass=*)"u8.ToArray() },
            ]));
        RoundTrip(new Asq("member"));
        RoundTrip(new AsqResponse(ResultCode.AffectsMultipleDsas));
        RoundTrip(new Quota([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]));
        RoundTrip(new DnInput("CN=u,DC=example,DC=com"));
        RoundTrip(new PolicyHints(PolicyHints.Enforce));
        RoundTrip(new PolicyHintsDeprecated(1));
        RoundTrip(new UpdateStatsResponse([new UpdateStat("1.2.840.113556.1.4.2208", [1])]));
        RoundTrip(new TreeDeleteEx(1000));
        RoundTrip(new SearchHints(SearchHint.RequireSortIndex(true), SearchHint.SoftSizeLimit(50)));
        RoundTrip(new ExpectedEntryCount(1, 1));
        RoundTrip(new SetCorrelationId(Guid.NewGuid()));
        RoundTrip(new CrossDomainMoveTarget("dc1.other.example.com"));
    }

    [Fact]
    public void ActiveDirectoryDecoding()
    {
        // The DirSync response comes under either OID.
        var response = new Control(AdControlOids.DirSyncEx, false, new DirSyncResponse(false, [1]).EncodeValue());
        Assert.Equal([1], new[] { response }.Find<DirSyncResponse>()!.Cookie);

        // The unsigned form of the flags is accepted too, but nothing over 32 bits.
        Assert.Equal(0x8000_0000, (uint)SdFlags.DecodeValue(Hex("30 07 02 05 00 80 00 00 00")).Flags);
        Assert.Throws<LdapFormatException>(() => SdFlags.DecodeValue(Hex("30 07 02 05 01 00 00 00 00")));
        Assert.Throws<LdapFormatException>(() => SetCorrelationId.DecodeValue(new byte[15]));
        Assert.Throws<LdapFormatException>(() => ExtendedDn.DecodeValue(Hex("30 03 02 01 02")));
        Assert.Throws<LdapFormatException>(() => GetStats.DecodeValue([1]));

        // An odd UTF-16 length.
        Assert.Throws<LdapFormatException>(() => VerifyName.DecodeValue(Hex("30 08 02 01 00 04 03 67 00 63")));
    }
}
