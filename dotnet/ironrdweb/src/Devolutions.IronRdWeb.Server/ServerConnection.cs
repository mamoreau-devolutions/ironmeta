using System.Net;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronRdWeb.Pdu;

namespace Devolutions.IronRdWeb.Server;

/// <summary>Who logged in on a connection, and who is about to.</summary>
internal sealed class ServerConnection(FeedTestServer server, Stream stream, int index, byte[]? binding) : IDisposable
{
    private const int MaxHead = 64 * 1024;

    private ISecurityContext? _security;
    private string? _user;

    public void Dispose() => _security?.Dispose();

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var buffer = new List<byte>();
        var chunk = new byte[4096];
        while (true)
        {
            int end;
            while ((end = Encoding.Latin1.GetString([.. buffer]).IndexOf("\r\n\r\n", StringComparison.Ordinal)) < 0)
            {
                var count = await stream.ReadAsync(chunk, cancellationToken).ConfigureAwait(false);
                if (count == 0 || buffer.Count > MaxHead)
                {
                    return;
                }

                buffer.AddRange(chunk.AsSpan(0, count));
            }

            var lines = Encoding.Latin1.GetString([.. buffer.Take(end)]).Split("\r\n");
            buffer.RemoveRange(0, end + 4);
            var words = lines[0].Split(' ');
            var headers = lines.Skip(1)
                .Select(line => line.Split(':', 2))
                .Where(parts => parts.Length == 2)
                .Select(parts => (parts[0], parts[1].Trim()))
                .ToList();
            var asked = new FeedServerRequest(index, words.ElementAtOrDefault(1) ?? string.Empty, headers, 0);
            var response = words[0] == "GET"
                ? await AnswerAsync(asked, cancellationToken).ConfigureAwait(false)
                : new FeedResponse { Status = 405 };
            server.Record(asked with { Status = response.Status });
            var close = server.Options.Close;
            await stream.WriteAsync(Encode(response, close), cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            if (close)
            {
                return;
            }
        }
    }

    private static byte[] Encode(FeedResponse response, bool close)
    {
        var head = new StringBuilder()
            .Append(FormattableString.Invariant($"HTTP/1.1 {response.Status} -\r\n"))
            .Append(FormattableString.Invariant($"Content-Length: {response.Body.Length}\r\n"))
            .Append(close ? "Connection: close\r\n" : string.Empty);
        foreach (var (name, value) in response.Headers)
        {
            head.Append(name).Append(": ").Append(value).Append("\r\n");
        }

        return [.. Encoding.Latin1.GetBytes(head.Append("\r\n").ToString()), .. response.Body];
    }

    private static FeedResponse Page(int status, string text, params (string Name, string Value)[] headers) => new()
    {
        Status = status,
        Headers = [("Content-Type", "text/html"), .. headers],
        Body = Encoding.UTF8.GetBytes(text),
    };

    private async Task<FeedResponse> AnswerAsync(FeedServerRequest asked, CancellationToken cancellationToken)
    {
        var options = server.Options;
        var path = asked.Target.Split('?')[0];
        if (options.Pages.TryGetValue(path, out var page))
        {
            return page;
        }

        if (options.Login == FeedLogin.None)
        {
            return Content(options, asked, path, null);
        }

        if (options.Login == FeedLogin.Cookie && path != FeedTestServer.LoginPath)
        {
            var cookie = asked.Header("Cookie")?.Split("; ")
                .FirstOrDefault(c => c.StartsWith(".ASPXAUTH=", StringComparison.Ordinal))?[".ASPXAUTH=".Length..];
            string? known = null;
            lock (server.Cookies)
            {
                _ = cookie is not null && server.Cookies.TryGetValue(cookie, out known);
            }

            return known is not null
                ? Content(options, asked, path, known)
                : Page(302, "<html>Object moved</html>", ("Location", $"{FeedTestServer.LoginPath}?ReturnUrl={path}"));
        }

        var (user, token, refusal) = await LogInAsync(options, asked, cancellationToken).ConfigureAwait(false);
        if (user is null)
        {
            return new FeedResponse
            {
                Status = 401,
                Headers = [.. (refusal ?? options.Schemes).Select(scheme => ("WWW-Authenticate", scheme))],
            };
        }

        var answer = options.Login == FeedLogin.Cookie ? GiveCookie(user) : Content(options, asked, path, user);
        return token is null
            ? answer
            : new FeedResponse
            {
                Status = answer.Status,
                Headers = [.. answer.Headers, ("WWW-Authenticate", token)],
                Body = answer.Body,
            };
    }

    private FeedResponse GiveCookie(string user)
    {
        var cookie = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        lock (server.Cookies)
        {
            server.Cookies[cookie] = user;
        }

        return new FeedResponse
        {
            Status = 200,
            Headers = [("Content-Type", $"{FeedSession.CookieType}; charset=utf-8")],
            Body = Encoding.ASCII.GetBytes(cookie),
        };
    }

    private static FeedResponse Content(FeedServerOptions options, FeedServerRequest asked, string path, string? user)
    {
        if (path == FeedDiscovery.FeedPath)
        {
            var isNew = asked.Header("Accept") is { } accept
                && accept.StartsWith(FeedSession.FeedType, StringComparison.Ordinal)
                && accept.Contains("radc_schema_version=2.0", StringComparison.Ordinal);
            var feed = options.Feed with
            {
                Version = isNew ? options.Feed.Version : SchemaVersion.V1_1,
                Publishers =
                [
                    .. options.Feed.Publishers.Select(publisher => publisher with
                    {
                        Resources =
                        [
                            .. publisher.Resources.Where(r => options.IsVisible?.Invoke(user, r) ?? true),
                        ],
                    }),
                ],
            };
            return new FeedResponse
            {
                Status = 200,
                Headers = [("Content-Type", isNew ? FeedSession.FeedType : "text/xml")],
                Body = Encoding.UTF8.GetBytes(feed.ToXml()),
            };
        }

        return options.Files.TryGetValue(path, out var file)
            ? new FeedResponse
            {
                Status = 200,
                Headers = [("Content-Type", "application/octet-stream")],
                Body = file,
            }
            : Page(404, "<html>404</html>");
    }

    /// <summary>The user, and the last token for the client; or what the 401 says, null for the schemes.</summary>
    private async Task<(string? User, string? Token, string[]? Refusal)> LogInAsync(
        FeedServerOptions options,
        FeedServerRequest asked,
        CancellationToken cancellationToken)
    {
        if (asked.Header("Authorization")?.Split(' ', 2) is not [var scheme, var text])
        {
            return (_user, null, null);
        }

        _user = null;
        if (!options.Schemes.Contains(scheme) || options.SecurityContextFactory is not { } factory)
        {
            return default;
        }

        try
        {
            _security ??= factory.CreateServer(new ServerSecurityOptions
            {
                Package = scheme == "NTLM" ? SecurityPackage.Ntlm : SecurityPackage.Negotiate,
                Accounts = options.Accounts,
                NetBiosComputerName = "RDWEB",
                ChannelBinding = binding,
                RequireChannelBinding = options.RequireChannelBinding,
            });
            var step = await _security.StepAsync(Convert.FromBase64String(text), cancellationToken).ConfigureAwait(false);
            var token = step.Token.IsEmpty ? null : $"{scheme} {Convert.ToBase64String(step.Token.Span)}";
            if (!step.IsComplete)
            {
                return (null, null, token is null ? null : [token]);
            }

            _user = Find(options.Accounts, _security.ClientName)?.UserName;
            Forget();
            return (_user, token, null);
        }
        catch (Exception e) when (e is SecurityContextException or FormatException or NotSupportedException)
        {
            Forget();
            return default;
        }
    }

    private static NetworkCredential? Find(IReadOnlyList<NetworkCredential> accounts, string? client)
    {
        var name = client?.Split('\\')[^1].Split('@')[0];
        return accounts.FirstOrDefault(a => a.UserName.Equals(name, StringComparison.OrdinalIgnoreCase));
    }

    private void Forget()
    {
        _security?.Dispose();
        _security = null;
    }
}
