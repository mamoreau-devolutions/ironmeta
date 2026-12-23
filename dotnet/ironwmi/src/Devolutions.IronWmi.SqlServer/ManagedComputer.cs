using System.Diagnostics;
using System.Security.Principal;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.SqlServer;

/// <summary>
/// The configuration of SQL Server on a computer over WMI: what SQL Server Configuration Manager shows and changes. It needs no
/// connection to SQL Server, which may be stopped. Its members can be used at the same time.
/// </summary>
/// <remarks>
/// A change is made at once. Those of protocols, startup parameters, the certificate and Always On apply when the service starts
/// again. The account must be an administrator of the server.
/// </remarks>
public sealed class ManagedComputer : IAsyncDisposable
{
    private const string RootNamespace = @"root\Microsoft\SQLServer";
    private const string Namespaces = "SELECT Name FROM __NAMESPACE";
    private const string ServiceClass = "SqlService";
    private const string AliasClass = "SqlServerAlias";

    /// <summary>Gives nothing, but only once the provider of the namespace has loaded.</summary>
    private const string Probe = "SELECT SQLServiceType FROM SqlService WHERE SQLServiceType = 0";

    private readonly WinRmClient? _winRm;
    private readonly WmiClient? _dcom;
    private readonly IAsyncDisposable _connection;

    private ManagedComputer(WinRmClient client, IAsyncDisposable connection, int version) =>
        (_winRm, _connection, Version) = (client, connection, version);

    private ManagedComputer(WmiClient client, IAsyncDisposable connection, int version) =>
        (_dcom, _connection, Version) = (client, connection, version);

    public WmiTransport Transport => _winRm is null ? WmiTransport.Dcom : WmiTransport.WinRm;

    /// <summary>
    /// The version of SQL Server whose namespace is used, the newest that answers, such as 16 for SQL Server 2022. It has the
    /// older instances too.
    /// </summary>
    public int Version { get; }

    /// <summary>
    /// Connects over WinRM, then over DCOM if <see cref="WmiQueryClient.IsUnavailable"/> says that the server has no WinRM.
    /// The current Windows user, if asked for, is that of this thread for both.
    /// </summary>
    /// <param name="winRm">For WinRM.</param>
    /// <param name="dcom">For DCOM; its namespace does not count.</param>
    /// <param name="cancellationToken">Gives up.</param>
    /// <exception cref="SqlServerException"><see cref="SqlServerError.NotInstalled"/>.</exception>
    public static async Task<ManagedComputer> ConnectAsync(
        WinRmOptions winRm, WmiClientOptions dcom, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(winRm);
        ArgumentNullException.ThrowIfNull(dcom);

        // Now: what follows the wait may run on a thread that impersonates nobody.
        using var user = dcom.UseCurrentUser && OperatingSystem.IsWindows()
            ? WindowsIdentity.GetCurrent(ifImpersonating: true)
            : null;
        try
        {
            return await ConnectAsync(winRm, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (!cancellationToken.IsCancellationRequested && WmiQueryClient.IsUnavailable(e))
        {
        }

        return await (user is not null && OperatingSystem.IsWindows()
            ? WindowsIdentity.RunImpersonatedAsync(user.AccessToken, () => ConnectAsync(dcom, cancellationToken))
            : ConnectAsync(dcom, cancellationToken)).ConfigureAwait(false);
    }

    /// <summary>Connects over WinRM.</summary>
    /// <inheritdoc cref="ConnectAsync(WinRmOptions, WmiClientOptions, CancellationToken)"/>
    public static async Task<ManagedComputer> ConnectAsync(WinRmOptions winRm, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(winRm);
        var transport = new WinRmTransport(winRm with
        {
            SecurityContextFactory = winRm.SecurityContextFactory ?? SspiSecurityContextFactory.Instance,
        });
        try
        {
            var root = new WinRmClient(transport, RootNamespace);
            var names = await FindAsync(() => NamesAsync(root.QueryRowsAsync(Namespaces, cancellationToken))).ConfigureAwait(false);
            foreach (var (version, name) in Rows.Versions(names ?? []))
            {
                var client = new WinRmClient(transport, $@"{RootNamespace}\{name}");
                var found = await FindAsync(async () =>
                {
                    await client.GetClassAsync(ServiceClass, cancellationToken).ConfigureAwait(false);
                    return await ReadAsync(client.QueryRowsAsync(Probe, cancellationToken)).ConfigureAwait(false);
                }).ConfigureAwait(false);
                if (found is not null)
                {
                    return new ManagedComputer(client, transport, version);
                }
            }

            throw NotInstalled();
        }
        catch
        {
            await transport.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>Connects over DCOM.</summary>
    /// <inheritdoc cref="ConnectAsync(WinRmOptions, WmiClientOptions, CancellationToken)"/>
    public static async Task<ManagedComputer> ConnectAsync(WmiClientOptions dcom, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dcom);
        var root = await FindAsync(() => WmiClient.ConnectAsync(dcom with { Namespace = RootNamespace }, cancellationToken))
            .ConfigureAwait(false) ?? throw NotInstalled();
        try
        {
            var names = await NamesAsync(root.QueryRowsAsync(Namespaces, cancellationToken)).ConfigureAwait(false);
            foreach (var (version, name) in Rows.Versions(names))
            {
                var client = await FindAsync(async () =>
                {
                    var child = await root.OpenNamespaceAsync(name, cancellationToken).ConfigureAwait(false);
                    await child.GetClassAsync(ServiceClass, cancellationToken: cancellationToken).ConfigureAwait(false);
                    await ReadAsync(child.QueryRowsAsync(Probe, cancellationToken)).ConfigureAwait(false);
                    return child;
                }).ConfigureAwait(false);
                if (client is not null)
                {
                    return new ManagedComputer(client, root, version);
                }
            }

            throw NotInstalled();
        }
        catch
        {
            await root.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>The services of all the instances.</summary>
    public async Task<IReadOnlyList<SqlService>> GetServicesAsync(CancellationToken cancellationToken = default) =>
        [.. (await QueryAsync(Rows.Select(ServiceClass), cancellationToken).ConfigureAwait(false)).Select(r => new SqlService(r))];

    /// <summary>The service of this name, such as <c>MSSQL$SQLEXPRESS</c>.</summary>
    /// <exception cref="SqlServerException"><see cref="SqlServerError.NotFound"/>.</exception>
    public async Task<SqlService> GetServiceAsync(string name, CancellationToken cancellationToken = default)
    {
        var wql = Rows.Select(ServiceClass, ("ServiceName", name));
        return new(await FirstAsync(wql, cancellationToken).ConfigureAwait(false) ?? throw NotFound($"service {name}"));
    }

    /// <summary>
    /// Starts a service. It returns once the server has taken the request: see <see cref="WaitForStateAsync"/>.
    /// </summary>
    /// <exception cref="SqlServerException">
    /// <see cref="SqlServerError.Method"/>: the server refused, as for all the methods that change something.
    /// </exception>
    public Task StartServiceAsync(SqlService service, CancellationToken cancellationToken = default) =>
        InvokeAsync(ServiceCall(service, "StartService"), cancellationToken);

    /// <summary>Stops a service, as <see cref="StartServiceAsync"/> starts it.</summary>
    public Task StopServiceAsync(SqlService service, CancellationToken cancellationToken = default) =>
        InvokeAsync(ServiceCall(service, "StopService"), cancellationToken);

    public Task PauseServiceAsync(SqlService service, CancellationToken cancellationToken = default) =>
        InvokeAsync(ServiceCall(service, "PauseService"), cancellationToken);

    public Task ResumeServiceAsync(SqlService service, CancellationToken cancellationToken = default) =>
        InvokeAsync(ServiceCall(service, "ResumeService"), cancellationToken);

    /// <summary>Waits until the service of this name is in a state, asking twice a second.</summary>
    /// <exception cref="TimeoutException">It was not, for this long.</exception>
    public async Task<SqlService> WaitForStateAsync(
        string name, SqlServiceState state, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        var start = Stopwatch.GetTimestamp();
        while (true)
        {
            var service = await GetServiceAsync(name, cancellationToken).ConfigureAwait(false);
            if (service.State == state)
            {
                return service;
            }

            if (Stopwatch.GetElapsedTime(start) >= timeout)
            {
                throw new TimeoutException($"service {name} is {service.State}, not {state}");
            }

            await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken).ConfigureAwait(false);
        }
    }

    public Task SetStartModeAsync(SqlService service, SqlStartMode mode, CancellationToken cancellationToken = default)
    {
        ArgumentOutOfRangeException.ThrowIfNegative((int)mode, nameof(mode));
        return InvokeAsync(ServiceCall(service, "SetStartMode").With("StartMode", (uint)mode), cancellationToken);
    }

    /// <summary>
    /// Sets the account that a service runs as. SQL Server also gives the account its rights on the files and the registry of
    /// the service, and restarts the service if it runs.
    /// </summary>
    /// <param name="service">The service.</param>
    /// <param name="account">Such as <c>EXAMPLE\sql</c> or <c>NT Service\MSSQLSERVER</c>.</param>
    /// <param name="password">Empty for a virtual or a managed account.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    public Task SetServiceAccountAsync(
        SqlService service, string account, string password, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(account);
        ArgumentNullException.ThrowIfNull(password);
        var call = ServiceCall(service, "SetServiceAccount")
            .With("ServiceStartName", account)
            .With("ServiceStartPassword", password);
        return InvokeAsync(call, cancellationToken);
    }

    /// <summary>
    /// Tells a service the new password of its account, without a restart. It does not change that of the account.
    /// </summary>
    public Task SetServicePasswordAsync(
        SqlService service, string oldPassword, string newPassword, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(oldPassword);
        ArgumentNullException.ThrowIfNull(newPassword);
        var call = ServiceCall(service, "SetServiceAccountPassword")
            .With("AccountOldPassword", oldPassword)
            .With("AccountNewPassword", newPassword);
        return InvokeAsync(call, cancellationToken);
    }

    /// <summary>
    /// The advanced properties of a service, such as <c>REGROOT</c>, <c>VSNAME</c>, <c>CLUSTERED</c>, <c>VERSION</c> and
    /// <c>SKUNAME</c>.
    /// </summary>
    public async Task<SqlAdvancedProperties> GetAdvancedPropertiesAsync(
        SqlService service, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(service);
        var wql = Rows.Select("SqlServiceAdvancedProperty", ("ServiceName", service.Name));
        return new(await QueryAsync(wql, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Sets an advanced property.</summary>
    /// <param name="property">The property, which is not read-only.</param>
    /// <param name="value">Of its <see cref="SqlAdvancedProperty.Kind"/>.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <exception cref="ArgumentException">The property is read-only, or the value of another kind.</exception>
    public Task SetAdvancedPropertyAsync(
        SqlAdvancedProperty property, object value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(property);
        if (property.IsReadOnly)
        {
            throw new ArgumentException($"{property.Name} is read-only", nameof(property));
        }

        value = Check(property.Name, property.Kind, value);
        var isText = property.Kind == SqlPropertyKind.Text;
        var call = new MethodCall(
            "SqlServiceAdvancedProperty",
            isText ? "SetStringValue" : "SetNumericalValue",
            ("PropertyIndex", property.Index),
            ("PropertyName", property.Name),
            ("ServiceName", property.ServiceName),
            ("SqlServiceType", (uint)property.ServiceType));
        call.With(isText ? "StrValue" : "NumValue", value is bool flag ? (flag ? 1u : 0u) : value);
        return InvokeAsync(call, cancellationToken);
    }

    /// <summary>
    /// Sets the startup parameters of an instance of the database engine, separated by semicolons: those of the paths of
    /// <c>master</c> (<c>-d</c>, <c>-l</c>) and of the log (<c>-e</c>) must stay.
    /// </summary>
    /// <exception cref="SqlServerException">The service has none, or the server refused.</exception>
    public async Task SetStartupParametersAsync(
        SqlService service, string parameters, CancellationToken cancellationToken = default)
    {
        const string Name = "STARTUPPARAMETERS";
        ArgumentException.ThrowIfNullOrEmpty(parameters);
        var properties = await GetAdvancedPropertiesAsync(service, cancellationToken).ConfigureAwait(false);
        var property = properties[Name] ?? throw NotFound($"{Name} of service {service.Name}");
        await SetAdvancedPropertyAsync(property, parameters, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The instances of the database engine, with their protocols.</summary>
    public Task<IReadOnlyList<SqlServerInstance>> GetInstancesAsync(CancellationToken cancellationToken = default) =>
        InstancesAsync(null, cancellationToken);

    /// <summary>The instance of this name: <c>MSSQLSERVER</c> is the default one.</summary>
    /// <exception cref="SqlServerException"><see cref="SqlServerError.NotFound"/>.</exception>
    public async Task<SqlServerInstance> GetInstanceAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        return (await InstancesAsync(name, cancellationToken).ConfigureAwait(false)) is [var instance, ..]
            ? instance
            : throw NotFound($"instance {name}");
    }

    private async Task<IReadOnlyList<SqlServerInstance>> InstancesAsync(string? name, CancellationToken cancellationToken)
    {
        Task<IReadOnlyList<WmiRow>> RowsOf(string className) => QueryAsync(
            name is null ? Rows.Select(className) : Rows.Select(className, ("InstanceName", name)), cancellationToken);

        var settings = await RowsOf("ServerSettings").ConfigureAwait(false);
        var protocols = await RowsOf("ServerNetworkProtocol").ConfigureAwait(false);
        var addresses = await RowsOf("ServerNetworkProtocolIPAddress").ConfigureAwait(false);
        var rows = await RowsOf("ServerNetworkProtocolProperty").ConfigureAwait(false);
        var properties = rows.Select(r => new SqlProtocolProperty(r, isClient: false)).ToList();
        return [.. settings.Select(s => new SqlServerInstance(s, protocols, addresses, properties))];
    }

    /// <summary>
    /// Enables or disables a protocol (<c>Tcp</c>, <c>Np</c>, <c>Sm</c>) of an instance, from its next start.
    /// </summary>
    public Task SetProtocolEnabledAsync(
        string instance, string protocol, bool isEnabled, CancellationToken cancellationToken = default) =>
        InvokeAsync(
            new("ServerNetworkProtocol", Enabling(isEnabled), ("InstanceName", instance), ("ProtocolName", protocol)),
            cancellationToken);

    /// <summary>
    /// Enables or disables an IP address of an instance, such as <c>IP1</c>. It counts when <c>ListenOnAllIPs</c> is not set.
    /// </summary>
    public Task SetIPAddressEnabledAsync(
        string instance, string ipAddress, bool isEnabled, CancellationToken cancellationToken = default)
    {
        var call = new MethodCall(
            "ServerNetworkProtocolIPAddress",
            Enabling(isEnabled),
            ("InstanceName", instance),
            ("IpAddressName", ipAddress),
            ("ProtocolName", "Tcp"));
        return InvokeAsync(call, cancellationToken);
    }

    /// <summary>Sets a property of a protocol, of an IP address or of a client protocol.</summary>
    /// <param name="property">The property.</param>
    /// <param name="value">Of its <see cref="SqlProtocolProperty.Kind"/>.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <exception cref="ArgumentException">The value is of another kind.</exception>
    public Task SetProtocolPropertyAsync(
        SqlProtocolProperty property, object value, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(property);
        value = Check(property.Name, property.Kind, value);
        var (method, parameter) = property.Kind switch
        {
            SqlPropertyKind.Text => ("SetStringValue", "StrValue"),
            SqlPropertyKind.Flag => ("SetFlag", "BoolValue"),
            _ => ("SetNumericalValue", "NumValue"),
        };
        var call = property.InstanceName is { } instance
            ? new MethodCall(
                "ServerNetworkProtocolProperty",
                method,
                ("InstanceName", instance),
                ("IPAddressName", property.IPAddressName),
                ("PropertyName", property.Name),
                ("PropertyType", property.PropertyType),
                ("ProtocolName", property.ProtocolName))
            : new MethodCall(
                "ClientNetworkProtocolProperty",
                method,
                ("PropertyIdx", property.Index),
                ("PropertyType", property.PropertyType),
                ("ProtocolName", property.ProtocolName));
        return InvokeAsync(call.With(parameter, value), cancellationToken);
    }

    /// <summary>
    /// The SHA-1 thumbprint of the certificate that an instance has for TLS; null when it makes its own.
    /// </summary>
    public async Task<string?> GetCertificateAsync(string instance, CancellationToken cancellationToken = default)
    {
        var call = SettingsCall(instance, "GetCurrentCertificate");
        var output = await InvokeAsync(call, cancellationToken).ConfigureAwait(false);
        var value = output.FirstOrDefault(p => p.Name.Equals("SHA", StringComparison.OrdinalIgnoreCase)).Value;
        return value is CimValue.String { Value: { Length: > 0 } thumbprint } ? thumbprint : null;
    }

    /// <summary>
    /// Sets the certificate of an instance, one of the computer's own store, by its SHA-1 thumbprint of 40 digits.
    /// </summary>
    /// <exception cref="ArgumentException">This is no thumbprint.</exception>
    public Task SetCertificateAsync(string instance, string thumbprint, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(thumbprint);
        if (thumbprint.Length != 40 || !thumbprint.All(char.IsAsciiHexDigit))
        {
            throw new ArgumentException("a thumbprint has 40 hexadecimal digits", nameof(thumbprint));
        }

        return InvokeAsync(SettingsCall(instance, "SetCurrentCertificate").With("SHA", thumbprint), cancellationToken);
    }

    public Task RemoveCertificateAsync(string instance, CancellationToken cancellationToken = default) =>
        InvokeAsync(SettingsCall(instance, "RemoveCertificate"), cancellationToken);

    /// <summary>
    /// The protocols of the clients on the computer, in the order in which they try them and the disabled ones last; none
    /// without a client that has them.
    /// </summary>
    public async Task<IReadOnlyList<SqlClientProtocol>> GetClientProtocolsAsync(CancellationToken cancellationToken = default)
    {
        var protocols = await QueryAsync(Rows.Select("ClientNetworkProtocol"), cancellationToken).ConfigureAwait(false);
        var rows = await QueryAsync(Rows.Select("ClientNetworkProtocolProperty"), cancellationToken).ConfigureAwait(false);
        var properties = rows.Select(r => new SqlProtocolProperty(r, isClient: true)).ToList();
        return
        [
            .. protocols.Select(p => new SqlClientProtocol(p, properties)).OrderBy(p => !p.IsEnabled).ThenBy(p => p.Order),
        ];
    }

    public Task SetClientProtocolEnabledAsync(
        string protocol, bool isEnabled, CancellationToken cancellationToken = default) =>
        InvokeAsync(ClientCall(protocol, Enabling(isEnabled)), cancellationToken);

    /// <summary>Sets the place in which clients try a protocol that is enabled, from 1.</summary>
    public Task SetClientProtocolOrderAsync(string protocol, uint order, CancellationToken cancellationToken = default) =>
        InvokeAsync(ClientCall(protocol, "SetOrderValue").With("OrderValue", order), cancellationToken);

    /// <summary>The aliases of the clients on the computer.</summary>
    public async Task<IReadOnlyList<SqlServerAlias>> GetAliasesAsync(CancellationToken cancellationToken = default) =>
        [.. (await QueryAsync(Rows.Select(AliasClass), cancellationToken).ConfigureAwait(false)).Select(r => new SqlServerAlias(r))];

    /// <summary>Creates an alias. To change one, delete it first.</summary>
    /// <exception cref="SqlServerException"><see cref="SqlServerError.AlreadyExists"/>.</exception>
    public async Task CreateAliasAsync(SqlServerAlias alias, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(alias);
        ArgumentException.ThrowIfNullOrEmpty(alias.Name, nameof(alias));
        ArgumentException.ThrowIfNullOrEmpty(alias.Server, nameof(alias));
        ArgumentException.ThrowIfNullOrEmpty(alias.Protocol, nameof(alias));
        ArgumentNullException.ThrowIfNull(alias.ConnectionString, nameof(alias));
        if (await HasAliasAsync(alias.Name, cancellationToken).ConfigureAwait(false))
        {
            throw new SqlServerException(SqlServerError.AlreadyExists, $"alias {alias.Name} already exists");
        }

        (string Name, string Value)[] properties =
        [
            ("AliasName", alias.Name),
            ("ServerName", alias.Server),
            ("ProtocolName", alias.Protocol),
            ("ConnectionString", alias.ConnectionString),
        ];
        if (_winRm is not null)
        {
            await _winRm
                .CreateAsync(AliasClass, [.. properties.Select(p => (p.Name, (Value)Value.Text(p.Value)))], cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        var definition = await _dcom!.GetClassAsync(AliasClass, cancellationToken: cancellationToken).ConfigureAwait(false);
        var instance = definition.SpawnInstance();
        foreach (var (name, value) in properties)
        {
            instance.Set(name, new CimValue.String(value));
        }

        await _dcom.PutAsync(instance, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes an alias.</summary>
    /// <exception cref="SqlServerException"><see cref="SqlServerError.NotFound"/>.</exception>
    public async Task DeleteAliasAsync(string name, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        if (!await HasAliasAsync(name, cancellationToken).ConfigureAwait(false))
        {
            throw NotFound($"alias {name}");
        }

        var alias = new MethodCall(AliasClass, "", ("AliasName", name));
        await (_winRm is null
            ? _dcom!.DeleteAsync(alias.Path, cancellationToken)
            : _winRm.DeleteAsync(AliasClass, alias.Selectors, cancellationToken)).ConfigureAwait(false);
    }

    /// <summary>
    /// Always On availability groups of an instance; null when it cannot have them, as with the Express edition.
    /// </summary>
    public async Task<SqlHadrSettings?> GetHadrAsync(string instance, CancellationToken cancellationToken = default)
    {
        var wql = Rows.Select("HADRServiceSettings", ("InstanceName", instance));
        return await FirstAsync(wql, cancellationToken).ConfigureAwait(false) is { } row ? new(row) : null;
    }

    /// <summary>Lets an instance have Always On availability groups or not, from its next start.</summary>
    /// <exception cref="SqlServerException">It cannot have them, or the server refused.</exception>
    public async Task SetHadrAsync(string instance, bool isEnabled, CancellationToken cancellationToken = default)
    {
        var settings = await GetHadrAsync(instance, cancellationToken).ConfigureAwait(false)
            ?? throw NotFound($"Always On availability groups of instance {instance}");
        var call = new MethodCall(
            "HADRServiceSettings",
            "ChangeHADRService",
            ("CanSetHADRService", settings.CanChange),
            ("InstanceName", settings.InstanceName));
        await InvokeAsync(call.With("HADRServiceEnabled", isEnabled ? 1u : 0u), cancellationToken).ConfigureAwait(false);
    }

    /// <exception cref="SqlServerException"><see cref="SqlServerError.NotFound"/>.</exception>
    public async Task<SqlFilestreamSettings> GetFilestreamAsync(string instance, CancellationToken cancellationToken = default)
    {
        var wql = Rows.Select("FilestreamSettings", ("InstanceName", instance));
        return new(await FirstAsync(wql, cancellationToken).ConfigureAwait(false) ?? throw NotFound($"instance {instance}"));
    }

    /// <summary>
    /// Sets the level of FILESTREAM and the share of its files. The instance also needs
    /// <c>sp_configure 'filestream access level'</c>.
    /// </summary>
    /// <returns>Whether it applies only once the service, or the computer, has started again.</returns>
    public async Task<bool> SetFilestreamAsync(
        string instance, SqlFilestreamLevel level, string shareName, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(shareName);
        var call = new MethodCall("FilestreamSettings", "EnableFilestream", ("InstanceName", instance))
            .With("AccessLevel", (uint)level)
            .With("ShareName", shareName);
        return (await CallAsync(call, cancellationToken).ConfigureAwait(false)).Code switch
        {
            0 => false,

            // ERROR_SUCCESS_REBOOT_REQUIRED and ERROR_SUCCESS_RESTART_REQUIRED, which are no failures.
            0x8007_0BC2 or 0x8007_0BC3 => true,
            var code => throw new SqlServerException(call.ToString(), code),
        };
    }

    public ValueTask DisposeAsync() => _connection.DisposeAsync();

    private Task<IReadOnlyList<WmiRow>> QueryAsync(string wql, CancellationToken cancellationToken) =>
        ReadAsync(_winRm is null ? _dcom!.QueryRowsAsync(wql, cancellationToken) : _winRm.QueryRowsAsync(wql, cancellationToken));

    private async Task<WmiRow?> FirstAsync(string wql, CancellationToken cancellationToken) =>
        await QueryAsync(wql, cancellationToken).ConfigureAwait(false) is [var row, ..] ? row : null;

    private async Task<bool> HasAliasAsync(string name, CancellationToken cancellationToken) =>
        await FirstAsync(Rows.Select(AliasClass, ("AliasName", name)), cancellationToken).ConfigureAwait(false) is not null;

    /// <summary>Calls a method that returns 0, and gives its output parameters.</summary>
    private async Task<IReadOnlyList<(string Name, CimValue? Value)>> InvokeAsync(
        MethodCall call, CancellationToken cancellationToken)
    {
        var (code, output) = await CallAsync(call, cancellationToken).ConfigureAwait(false);
        return code == 0 ? output : throw new SqlServerException(call.ToString(), code);
    }

    private async Task<(uint Code, IReadOnlyList<(string Name, CimValue? Value)> Output)> CallAsync(
        MethodCall call, CancellationToken cancellationToken)
    {
        IReadOnlyList<(string Name, CimValue? Value)> output;
        if (_winRm is not null)
        {
            output = await _winRm
                .InvokeTypedAsync(call.ClassName, call.Selectors, call.Method, call.Arguments, cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            var instance = await _dcom!.InvokeAsync(call.Path, call.Method, call.Arguments, cancellationToken).ConfigureAwait(false);
            output = instance is null ? [] : [.. instance.Properties().Select(p => (p.Name, p.Value))];
        }

        var value = output.FirstOrDefault(p => p.Name.Equals("ReturnValue", StringComparison.OrdinalIgnoreCase)).Value;
        return value is CimValue.Uint32 code
            ? (code.Value, output)
            : throw new WireFormatException($"{call} returned no value");
    }

    private static MethodCall ServiceCall(SqlService service, string method)
    {
        ArgumentNullException.ThrowIfNull(service);
        return new(ServiceClass, method, ("ServiceName", service.Name), ("SQLServiceType", (uint)service.Type));
    }

    private static MethodCall SettingsCall(string instance, string method) =>
        new("ServerSettings", method, ("InstanceName", instance));

    private static MethodCall ClientCall(string protocol, string method) =>
        new("ClientNetworkProtocol", method, ("ProtocolName", protocol));

    private static string Enabling(bool isEnabled) => isEnabled ? "SetEnable" : "SetDisable";

    /// <summary>The value, as the type of its kind.</summary>
    private static object Check(string name, SqlPropertyKind kind, object value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return (kind, value) switch
        {
            (SqlPropertyKind.Text, string) or (SqlPropertyKind.Flag, bool) or (SqlPropertyKind.Number, uint) => value,
            (SqlPropertyKind.Number, int and >= 0 and var number) => (uint)number,
            _ => throw new ArgumentException($"{name} takes a {kind}, not a {value.GetType().Name}", nameof(value)),
        };
    }

    private static async Task<IReadOnlyList<WmiRow>> ReadAsync(IAsyncEnumerable<WmiRow> rows)
    {
        var list = new List<WmiRow>();
        await foreach (var row in rows.ConfigureAwait(false))
        {
            list.Add(row);
        }

        return list;
    }

    private static async Task<IReadOnlyList<string>> NamesAsync(IAsyncEnumerable<WmiRow> rows) =>
        [.. (await ReadAsync(rows).ConfigureAwait(false)).Select(r => r.Text("Name"))];

    /// <summary>
    /// Null when the namespace, its classes or their provider do not exist: a version of SQL Server that is not, or no longer,
    /// installed. Other failures, such as a refused access, are the caller's.
    /// </summary>
    private static async Task<T?> FindAsync<T>(Func<Task<T>> work)
        where T : class
    {
        try
        {
            return await work().ConfigureAwait(false);
        }
        catch (Exception e) when (IsMissing(e))
        {
            return null;
        }
    }

    // WinRM says "DestinationUnreachable" for a namespace or a class that does not exist, without the code of WMI.
    private static bool IsMissing(Exception exception) =>
        exception is WsManFaultException { Fault.Subcode: { } subcode }
            && subcode[(subcode.LastIndexOf(':') + 1)..] == "DestinationUnreachable"
        || unchecked((uint)WmiError.HResultOf(exception))
            is 0x8004_1002 // WBEM_E_NOT_FOUND
            or 0x8004_100E // WBEM_E_INVALID_NAMESPACE
            or 0x8004_1010 // WBEM_E_INVALID_CLASS
            or 0x8004_1011 // WBEM_E_PROVIDER_NOT_FOUND
            or 0x8004_1012 // WBEM_E_INVALID_PROVIDER_REGISTRATION
            or 0x8004_1013; // WBEM_E_PROVIDER_LOAD_FAILURE

    private static SqlServerException NotInstalled() =>
        new(SqlServerError.NotInstalled, "the server has no WMI provider of SQL Server");

    private static SqlServerException NotFound(string what) => new(SqlServerError.NotFound, $"{what} does not exist");
}
