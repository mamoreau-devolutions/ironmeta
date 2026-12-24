using Devolutions.IronMeta.Core;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>Why a feed or one of its files cannot be had.</summary>
public enum FeedError
{
    /// <summary>It is not XML, or XML that no feed needs: a DTD, entities, or too much of it.</summary>
    Xml,

    /// <summary>Something breaks its format.</summary>
    Malformed,

    /// <summary>It is longer than this side reads.</summary>
    TooLarge,

    /// <summary>Not a URL, or not one of HTTPS.</summary>
    InvalidUrl,

    /// <summary>The URL is one of HTTP, and <see cref="FeedOptions.AllowHttp"/> is not set.</summary>
    NotEncrypted,

    /// <summary>
    /// A link or a redirect leads to another host than that of the feed. The credentials and the cookies are not for it: see
    /// <see cref="FeedOptions.OtherHosts"/>. Where a redirect of the feed itself is to be followed, make a new client with
    /// <see cref="FeedException.Url"/>, once the user agrees to log in there.
    /// </summary>
    OtherHost,

    TooManyRedirects,

    /// <summary>The server refused the credentials (401).</summary>
    Unauthorized,

    /// <summary>The server asks to log in again after it gave its cookie.</summary>
    LoginLoop,

    /// <summary>
    /// The server answered with a page for a browser, most likely one to log in with a form or somewhere else.
    /// </summary>
    WebPage,

    /// <summary>There is no such feed or file (404).</summary>
    NotFound,

    /// <summary>The server answered with <see cref="FeedException.Status"/>.</summary>
    Status,

    /// <summary>Only <c>.rdp</c> files are for downloading: others could be programs.</summary>
    UnsafeFile,
}

/// <summary>What a server sent, or where it leads to, is refused.</summary>
public sealed class FeedException : WireFormatException
{
    internal FeedException(FeedError error, string message, Uri? url = null, Exception? innerException = null)
        : base(url is null ? message : $"{url.GetLeftPart(UriPartial.Path)} {message}", innerException!)
    {
        Error = error;
        Url = url;
    }

    public FeedError Error { get; }

    /// <summary>What was asked for or led to. Its query, which the message leaves out, may hold a token.</summary>
    public Uri? Url { get; }

    /// <summary>The status of the answer, with <see cref="FeedError.Status"/>.</summary>
    public int? Status { get; internal init; }

    internal static FeedException Malformed(string what, string reason) =>
        new(FeedError.Malformed, $"malformed {what}: {reason}");

    internal static FeedException TooLarge(string what, int max) =>
        new(FeedError.TooLarge, $"{what} is longer than {max} bytes");

    internal static FeedException NotEncrypted(Uri url) => new(FeedError.NotEncrypted, "is not HTTPS", url);

    internal static FeedException OtherHost(Uri url) =>
        new(FeedError.OtherHost, "is on another host than the feed", url);

    internal static FeedException UnsafeFile(string extension) =>
        new(FeedError.UnsafeFile, $"a file `{extension}` is not downloaded, only .rdp files are");
}
