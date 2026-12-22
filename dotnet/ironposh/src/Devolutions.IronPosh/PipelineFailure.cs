using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>Tells a client that a pipeline failed, in place of a server that never saw it.</summary>
internal static class PipelineFailure
{
    public static IEnumerable<PsrpBlock> Blocks(Guid poolId, Guid pipelineId, PsErrorRecord error)
    {
        var message = PsrpMessage.Create(
            PsrpDestination.Client, PsrpMessageType.PipelineState, poolId, pipelineId,
            new PipelineStateMessage(PsPipelineState.Failed, error).ToValue());

        // The numbers of its own fragments cannot meet those of a server: nothing else is on the stream of this pipeline.
        return new Fragmenter(OutOfProcessPacket.MaxFragmentSize).Fragment(message).Select(b => new PsrpBlock(pipelineId, b));
    }
}
