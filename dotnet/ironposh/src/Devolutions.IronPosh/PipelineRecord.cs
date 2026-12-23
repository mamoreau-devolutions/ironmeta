using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>Something that a pipeline wrote: one of the records below.</summary>
public abstract record PipelineRecord
{
    private protected PipelineRecord()
    {
    }
}

/// <summary>An object of the output.</summary>
public sealed record OutputRecord(PsValue Value) : PipelineRecord;

/// <summary>An error that did not end the pipeline.</summary>
public sealed record ErrorRecord(PsErrorRecord Error) : PipelineRecord;

/// <summary>What <c>Write-Warning</c> writes.</summary>
public sealed record WarningRecord(PsInformationalRecord Warning) : PipelineRecord;

/// <summary>What <c>Write-Verbose</c> writes, when the session's preferences let it.</summary>
public sealed record VerboseRecord(PsInformationalRecord Verbose) : PipelineRecord;

/// <summary>What <c>Write-Debug</c> writes, when the session's preferences let it.</summary>
public sealed record DebugRecord(PsInformationalRecord Debug) : PipelineRecord;

/// <summary>What <c>Write-Progress</c> writes.</summary>
public sealed record ProgressRecord(PsProgressRecord Progress) : PipelineRecord;

/// <summary>What <c>Write-Information</c> and <c>Write-Host</c> write.</summary>
public sealed record InformationRecord(PsInformationRecord Information) : PipelineRecord;

/// <summary>A call to the host, for whoever reads to make: no reader is given it.</summary>
internal sealed record HostCallRecord(PsHostCall Call) : PipelineRecord;

/// <summary>All that a pipeline wrote, except its progress.</summary>
public sealed class PipelineResult
{
    private readonly List<PsValue> _output = [];
    private readonly List<PsErrorRecord> _errors = [];
    private readonly List<PsInformationalRecord> _warnings = [];
    private readonly List<PsInformationalRecord> _verbose = [];
    private readonly List<PsInformationalRecord> _debug = [];
    private readonly List<PsInformationRecord> _information = [];

    public IReadOnlyList<PsValue> Output => _output;

    /// <summary>
    /// The errors that did not end the pipeline. A script goes on after most errors: look here before trusting its output.
    /// </summary>
    public IReadOnlyList<PsErrorRecord> Errors => _errors;

    public IReadOnlyList<PsInformationalRecord> Warnings => _warnings;

    public IReadOnlyList<PsInformationalRecord> Verbose => _verbose;

    public IReadOnlyList<PsInformationalRecord> Debug => _debug;

    public IReadOnlyList<PsInformationRecord> Information => _information;

    public bool HadErrors => _errors.Count > 0;

    /// <summary>The result itself, when there was no error.</summary>
    /// <exception cref="PipelineFailedException">There was one; it has the first.</exception>
    public PipelineResult EnsureNoErrors() => HadErrors ? throw new PipelineFailedException(_errors[0]) : this;

    internal void Add(PipelineRecord record)
    {
        switch (record)
        {
            case OutputRecord r:
                _output.Add(r.Value);
                break;
            case ErrorRecord r:
                _errors.Add(r.Error);
                break;
            case WarningRecord r:
                _warnings.Add(r.Warning);
                break;
            case VerboseRecord r:
                _verbose.Add(r.Verbose);
                break;
            case DebugRecord r:
                _debug.Add(r.Debug);
                break;
            case InformationRecord r:
                _information.Add(r.Information);
                break;
        }
    }

    /// <summary>The texts of the output, one on each line.</summary>
    public override string ToString() => string.Join(Environment.NewLine, _output);
}
