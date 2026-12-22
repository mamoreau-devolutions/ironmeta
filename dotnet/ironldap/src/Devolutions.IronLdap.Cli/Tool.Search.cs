using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Cli;

internal sealed partial class Tool
{
    private async Task SearchAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        var request = new SearchRequest(
            args.Url.Dn,
            args.Url.Scope ?? SearchScope.BaseObject,
            args.Url.Filter ?? Filter.MatchAll)
        {
            Attributes = args.Url.Attributes,
        };
        CheckOptions(args);
        var controls = ControlsOf(args);
        if (args.Follow)
        {
            await FollowAsync(client, args, request, controls, cancellationToken);
            return;
        }

        if (args.DirSync is { } path)
        {
            await DirSyncAsync(client, request, path, cancellationToken);
            return;
        }

        var (count, references) = (0, new List<IReadOnlyList<string>>());
        LdapResponse? response;
        if (args.Page is { } page)
        {
            using var search = client.SearchPaged(request, page, controls);
            await PrintAsync(search);
            response = search.Response;
        }
        else
        {
            using var search = client.Search(request, controls);
            await PrintAsync(search);
            response = search.Response;
        }

        if (args.Notify)
        {
            return;
        }

        var answers = response?.Controls ?? [];
        if (answers.Find<VlvResponse>() is { } view)
        {
            Print($"# view: entry {view.TargetPosition} of {view.ContentCount}");
        }

        // An attribute scoped query that could not see every entry says so in its response.
        if (answers.Find<AsqResponse>() is { Result: { IsSuccess: false } partial })
        {
            Print($"# asq: {partial}");
        }

        if (args.Stats)
        {
            Print(answers.Find<GetStatsResponse>());
        }

        foreach (var uris in references)
        {
            Print($"# reference: {string.Join(' ', uris)}");
        }

        await FlushAsync();
        await Error.WriteLineAsync($"{count} entries");

        async Task PrintAsync(IAsyncEnumerable<SearchItem> items)
        {
            await foreach (var item in items.WithCancellation(cancellationToken))
            {
                switch (item)
                {
                    case SearchItem.Entry entry:
                        count++;
                        Print(entry.Value);
                        if (args.Notify || count % 100 == 1)
                        {
                            await FlushAsync();
                        }

                        break;
                    case SearchItem.Reference reference when !args.Notify:
                        references.Add(reference.Uris);
                        break;
                }
            }
        }
    }

    private static void CheckOptions(Arguments args)
    {
        var hasControls = args.Sort.Count > 0 || args.Vlv is not null || args.Asq is not null || args.ShowDeleted
            || args.SearchOptions != SearchOptionsFlags.None || args.SdFlags is not null || args.ExtendedDn;
        if (args.Vlv is not null && (args.Sort.Count == 0 || args.Page is not null))
        {
            throw new UsageException("--vlv needs --sort, and does not go with --page");
        }

        if (args.Stats && (args.Page is not null || args.Follow || args.DirSync is not null || args.Notify))
        {
            throw new UsageException("--stats does not go with --page, --follow, --dirsync or --notify");
        }

        if (args.Notify && (hasControls || args.Page is not null || args.Follow || args.DirSync is not null))
        {
            throw new UsageException("--notify goes alone");
        }

        if (args.Follow && (args.Page is not null || args.Vlv is not null || args.DirSync is not null))
        {
            throw new UsageException("--follow does not go with --page, --vlv or --dirsync");
        }

        if (args.DirSync is not null && (hasControls || args.Page is not null))
        {
            throw new UsageException("--dirsync goes alone, without --sort, --vlv or --page");
        }
    }

    private static List<Control> ControlsOf(Arguments args)
    {
        List<Control> controls = [];
        if (args.Sort.Count > 0)
        {
            controls.Add(Control.Create(new SortRequest(args.Sort), true));
        }

        if (args.Vlv is { } vlv)
        {
            controls.Add(Control.Create(vlv, true));
        }

        if (args.SearchOptions != SearchOptionsFlags.None)
        {
            controls.Add(Control.Create(new SearchOptions(args.SearchOptions), true));
        }

        if (args.SdFlags is { } parts)
        {
            controls.Add(Control.Create(new SdFlags(parts), true));
        }

        if (args.ShowDeleted)
        {
            controls.Add(Control.Create(new ShowDeleted(), true));
        }

        if (args.ExtendedDn)
        {
            controls.Add(Control.Create(new ExtendedDn(ExtendedDnFormat.String), true));
        }

        if (args.Asq is { } attribute)
        {
            controls.Add(Control.Create(new Asq(attribute), true));
        }

        if (args.Stats)
        {
            // The named statistics of Windows Server 2012 and later, with the filter and indexes; not critical, so that
            // a server without it still searches.
            controls.Add(Control.Create(new GetStats(GetStatsFlags.Stats | GetStatsFlags.ExtendedFormat)));
        }

        if (args.Notify)
        {
            controls.Add(Control.Create(new Notification(), true));
        }

        return controls;
    }

    private async Task FollowAsync(
        LdapClient client,
        Arguments args,
        SearchRequest request,
        List<Control> controls,
        CancellationToken cancellationToken)
    {
        await using var follower = new ReferralFollower(args.Client);
        var found = await follower.SearchAsync(client, request, controls, cancellationToken);
        foreach (var entry in found.Entries)
        {
            Print(entry);
        }

        foreach (var url in found.Followed)
        {
            Print($"# followed: {url}");
        }

        foreach (var (uris, error) in found.Failed)
        {
            Print($"# not followed: {string.Join(' ', uris)} ({Describe(error)})");
        }

        await FlushAsync();
        await Error.WriteLineAsync($"{found.Entries.Count} entries");
    }

    private async Task DirSyncAsync(
        LdapClient client,
        SearchRequest request,
        string path,
        CancellationToken cancellationToken)
    {
        var cookie = File.Exists(path) ? await File.ReadAllBytesAsync(path, cancellationToken) : [];
        var (entries, next) = await client.DirSyncAsync(request, DirSyncFlags.None, cookie, cancellationToken);
        foreach (var entry in entries)
        {
            Print(entry);
        }

        // Saved only once every change is out: those that nobody read come again.
        await FlushAsync();
        await File.WriteAllBytesAsync(path, next, cancellationToken);
        await Error.WriteLineAsync($"{entries.Count} changed entries");
    }
}
