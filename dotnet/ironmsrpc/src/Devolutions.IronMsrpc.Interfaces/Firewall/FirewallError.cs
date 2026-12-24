namespace Devolutions.IronMsrpc.Interfaces.Firewall;

/// <summary>The Win32 errors that the methods return.</summary>
public static class FirewallError
{
    public const uint Success = 0;

    /// <summary>There is no such rule, or nothing set the setting.</summary>
    public const uint FileNotFound = 2;

    public const uint AccessDenied = 5;
    public const uint InvalidHandle = 6;
    public const uint NotSupported = 50;
    public const uint InvalidParameter = 87;
    public const uint AlreadyExists = 183;

    /// <summary>The buffer is too small.</summary>
    public const uint MoreData = 234;
}

/// <summary>Why a rule was not written.</summary>
public enum FirewallRuleFailure
{
    /// <summary>The client did not send the rule, because the server would have kept another one.</summary>
    NotWritable,

    /// <summary>The server refused the rule.</summary>
    Refused,

    /// <summary>
    /// The server took the rule, but ignores a part of it: what it enforces is another rule. It is in the store.
    /// </summary>
    Altered,
}

/// <summary>A rule was not written, or not as it is.</summary>
public sealed class FirewallRuleException : Exception
{
    internal FirewallRuleException(
        FirewallRuleFailure failure, string message, uint status = 0, FirewallRuleStatus? ruleStatus = null)
        : base(message)
    {
        Failure = failure;
        Status = status;
        RuleStatus = ruleStatus;
    }

    public FirewallRuleFailure Failure { get; }

    /// <summary>One of <see cref="FirewallError"/>, when the server refused the rule.</summary>
    public uint Status { get; }

    /// <summary>What is wrong with the rule, when the server says it.</summary>
    public FirewallRuleStatus? RuleStatus { get; }
}
