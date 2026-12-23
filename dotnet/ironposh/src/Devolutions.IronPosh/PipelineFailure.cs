using System.Buffers.Binary;
using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>Tells a client how a pipeline ended, in place of a server that never saw it or says nothing more.</summary>
internal static class PipelineFailure
{
    /// <summary>A pipeline of which the transport told that it failed.</summary>
    public static IEnumerable<PsrpBlock> Blocks(Guid poolId, Guid pipelineId, PowerShellException failure) =>
        Blocks(poolId, pipelineId, new PsErrorRecord(failure.Message) { Category = PsErrorCategory.ConnectionError });

    public static IEnumerable<PsrpBlock> Blocks(Guid poolId, Guid pipelineId, PsErrorRecord error) =>
        Blocks(poolId, pipelineId, new PipelineStateMessage(PsPipelineState.Failed, error));

    /// <summary>One that was stopped before the server had it.</summary>
    public static IEnumerable<PsrpBlock> Stopped(Guid poolId, Guid pipelineId) => Blocks(
        poolId, pipelineId, new PipelineStateMessage(PsPipelineState.Stopped, new PsErrorRecord("The pipeline has been stopped.")
        {
            Category = PsErrorCategory.OperationStopped,
            FullyQualifiedErrorId = "PipelineStopped",
        }));

    private static IEnumerable<PsrpBlock> Blocks(Guid poolId, Guid pipelineId, PipelineStateMessage state)
    {
        var message = PsrpMessage.Create(
            PsrpDestination.Client, PsrpMessageType.PipelineState, poolId, pipelineId, state.ToValue());
        foreach (var block in new Fragmenter(OutOfProcessPacket.MaxFragmentSize).Fragment(message))
        {
            // A message of the server may have been cut off, and servers count from 1: this one must not be taken for its rest.
            BinaryPrimitives.WriteInt64BigEndian(block, long.MaxValue);
            yield return new PsrpBlock(pipelineId, block);
        }
    }
}
