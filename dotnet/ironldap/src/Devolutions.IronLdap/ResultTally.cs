using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap;

/// <summary>
/// What a call has gathered so far, all its pages and rounds together, against <see cref="LdapClientOptions.MaxResults"/>
/// and <see cref="LdapClientOptions.MaxResultBytes"/>.
/// </summary>
internal sealed class ResultTally(int? maxResults, long? maxBytes)
{
    private int _results;
    private long _bytes;

    public ResultTally(LdapClientOptions options)
        : this(options.MaxResults, options.MaxResultBytes)
    {
    }

    /// <summary>With the stricter limits of both.</summary>
    public ResultTally(LdapClientOptions first, LdapClientOptions second)
        : this(Min(first.MaxResults, second.MaxResults), Min(first.MaxResultBytes, second.MaxResultBytes))
    {
    }

    /// <summary>Counts a message: every one, also those without a result, as pages can be empty without end.</summary>
    public void Add(LdapMessage message, int size)
    {
        _bytes += size;
        if (message.ProtocolOp is SearchResultEntry or SearchResultReference)
        {
            _results++;
        }

        if (_results > maxResults)
        {
            throw new LdapLimitExceededException($"the server returned more than {maxResults} results");
        }

        if (_bytes > maxBytes)
        {
            throw new LdapLimitExceededException($"the server returned more than {maxBytes} bytes");
        }
    }

    private static T? Min<T>(T? first, T? second)
        where T : struct, IComparable<T> =>
        first is not { } a ? second : second is not { } b ? first : a.CompareTo(b) <= 0 ? a : b;
}
