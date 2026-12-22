using System.Buffers.Binary;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Server;

/// <summary>
/// The numbers of the pool and the pipeline that messages have in their headers. Some clients write them in another byte
/// order than in WinRM's requests. A server that goes by the requests, as Windows does, does not notice; what is behind
/// this one may go by the messages.
/// </summary>
internal static class MessageIds
{
    private const int PoolOffset = Fragmenter.HeaderSize + 8;
    private const int PipelineOffset = PoolOffset + 16;
    private const int End = PipelineOffset + 16;

    /// <summary>The numbers of the first message; null when the fragment does not have them whole.</summary>
    public static (Guid Pool, Guid Pipeline)? Read(ReadOnlySpan<byte> block) => block.Length >= End
        ? (new Guid(block.Slice(PoolOffset, 16)), new Guid(block.Slice(PipelineOffset, 16)))
        : null;

    /// <summary>Gives all messages that start in a block these numbers. What is not fragments is left alone.</summary>
    public static void Write(Span<byte> block, Guid pool, Guid pipeline)
    {
        while (block.Length >= Fragmenter.HeaderSize)
        {
            var length = BinaryPrimitives.ReadInt32BigEndian(block[17..]);
            if (length < 0 || length > block.Length - Fragmenter.HeaderSize)
            {
                return;
            }

            var isFirst = BinaryPrimitives.ReadInt64BigEndian(block[8..]) == 0;
            if (isFirst && Fragmenter.HeaderSize + length >= End)
            {
                pool.TryWriteBytes(block[PoolOffset..]);
                pipeline.TryWriteBytes(block[PipelineOffset..]);
            }

            block = block[(Fragmenter.HeaderSize + length)..];
        }
    }
}
