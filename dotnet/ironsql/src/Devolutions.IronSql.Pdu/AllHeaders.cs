using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>A query notification subscription ([MS-TDS] 2.2.5.3.1).</summary>
/// <param name="Timeout">The lifetime of the subscription, in milliseconds.</param>
public sealed record QueryNotification(string NotifyId, string SsbDeployment, uint? Timeout = null);

/// <summary>An activity to correlate traces with.</summary>
public sealed record TraceActivity(Guid ActivityId, uint Sequence);

/// <summary>The <c>ALL_HEADERS</c> in front of batches, RPCs and transaction manager requests ([MS-TDS] 2.2.5.3).</summary>
/// <param name="TransactionDescriptor">The current transaction; 0 in auto-commit mode.</param>
/// <param name="OutstandingRequestCount">The requests in progress on the connection: 1 without MARS.</param>
public sealed record AllHeaders(
    ulong TransactionDescriptor = 0,
    uint OutstandingRequestCount = 1,
    QueryNotification? QueryNotification = null,
    TraceActivity? TraceActivity = null)
{
    private const string Name = "ALL_HEADERS";
    private const ushort TypeQueryNotifications = 1;
    private const ushort TypeTransactionDescriptor = 2;
    private const ushort TypeTraceActivity = 3;

    public static AllHeaders Decode(ref TdsReader reader)
    {
        var body = SplitCounted(ref reader, "TotalLength");
        var headers = new AllHeaders(OutstandingRequestCount: 0);
        var hasTransaction = false;
        var seen = 0;
        while (!body.IsEmpty)
        {
            var header = SplitCounted(ref body, "HeaderLength");
            var type = header.ReadUInt16();
            if (type <= TypeTraceActivity && (seen & (1 << type)) != 0)
            {
                throw new WireFormatException($"{Name}: two headers of type {type}");
            }

            seen |= 1 << type;
            switch (type)
            {
                case TypeQueryNotifications:
                    headers = headers with
                    {
                        QueryNotification = new QueryNotification(
                            TdsStrings.DecodeUtf16(header.ReadUsVarByte()),
                            TdsStrings.DecodeUtf16(header.ReadUsVarByte()),
                            header.IsEmpty ? null : header.ReadUInt32()),
                    };
                    break;
                case TypeTransactionDescriptor:
                    headers = headers with
                    {
                        TransactionDescriptor = header.ReadUInt64(),
                        OutstandingRequestCount = header.ReadUInt32(),
                    };
                    hasTransaction = true;
                    break;
                case TypeTraceActivity:
                    headers = headers with
                    {
                        TraceActivity = new TraceActivity(new Guid(header.ReadBytes(16)), header.ReadUInt32()),
                    };
                    break;
                default:
                    throw new WireFormatException($"{Name}: unknown header type {type}");
            }

            // What a filter does not see must not pass.
            header.EnsureEnd();
        }

        // The transaction descriptor is mandatory ([MS-TDS] 2.2.5.3).
        return hasTransaction ? headers : throw new WireFormatException($"{Name}: no transaction descriptor");
    }

    public void Encode(WireWriter writer)
    {
        var start = writer.Length;
        writer.WriteUInt32LittleEndian(0); // TotalLength, patched below.
        if (QueryNotification is { } notification)
        {
            var headerStart = writer.Length;
            writer.WriteUInt32LittleEndian(0);
            writer.WriteUInt16LittleEndian(TypeQueryNotifications);
            WriteField(writer, notification.NotifyId, "NotifyId");
            WriteField(writer, notification.SsbDeployment, "SSBDeployment");
            if (notification.Timeout is { } timeout)
            {
                writer.WriteUInt32LittleEndian(timeout);
            }

            writer.Patch32(headerStart, writer.Length - headerStart);
        }

        writer.WriteUInt32LittleEndian(18);
        writer.WriteUInt16LittleEndian(TypeTransactionDescriptor);
        writer.WriteUInt64LittleEndian(TransactionDescriptor);
        writer.WriteUInt32LittleEndian(OutstandingRequestCount);
        if (TraceActivity is { } activity)
        {
            writer.WriteUInt32LittleEndian(26);
            writer.WriteUInt16LittleEndian(TypeTraceActivity);
            writer.WriteGuid(activity.ActivityId);
            writer.WriteUInt32LittleEndian(activity.Sequence);
        }

        writer.Patch32(start, writer.Length - start);
    }

    /// <summary>Reads a 32-bit length that counts itself, then what it covers.</summary>
    private static TdsReader SplitCounted(ref TdsReader reader, string field)
    {
        var length = reader.ReadUInt32();
        return length >= 4
            ? reader.Split(length - 4)
            : throw new WireFormatException($"{Name}: {field} is shorter than itself");
    }

    private static void WriteField(WireWriter writer, string text, string field)
    {
        // Counted in bytes, on 16 bits.
        writer.WriteUInt16LittleEndian(TdsStrings.ToUInt16(checked(text.Length * 2), Name, field));
        writer.WriteUtf16(text);
    }
}
