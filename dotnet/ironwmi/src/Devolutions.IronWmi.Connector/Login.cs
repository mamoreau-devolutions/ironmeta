using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi.Connector;

/// <summary>
/// The operations on the object that <see cref="WmiId.ClsidWbemLevel1Login"/> activates: the login to a namespace.
/// </summary>
public static class LoginOperation
{
    /// <summary>
    /// <c>IWbemLevel1Login::NTLMLogin</c>, despite its name the login of every authentication package: the caller is who the
    /// DCOM connection authenticated. It returns the <c>IWbemServices</c> of the namespace.
    /// </summary>
    /// <param name="ns">The namespace, such as <c>root\cimv2</c>.</param>
    /// <param name="locale">The preferred locale, such as <c>MS_409</c>; null lets the server choose.</param>
    public static WmiOperation<ObjRef> Login(string ns, string? locale = null) => Operations.Interface(
        "IWbemLevel1Login::NTLMLogin",
        Level1LoginOpnum.NtlmLogin,
        new NtlmLoginRequest(NetworkResource(ns), locale).Encode);

    /// <summary>
    /// <c>IWbemLoginClientID::SetClientInfo</c>, before the login: the client's NetBIOS name and a number of its choice,
    /// for the server's logs. A server may not implement the interface, which must not stop the login.
    /// </summary>
    public static WmiOperation<WbemStatus> SetClientInfo(string machine, int processId) => Operations.Status(
        "IWbemLoginClientID::SetClientInfo",
        LoginOpnum.SetClientInfo,
        new SetClientInfoRequest(machine, processId).Encode);

    /// <summary>The namespace as the login expects it: <c>//./root/cimv2</c> for <c>root\cimv2</c>.</summary>
    public static string NetworkResource(string ns)
    {
        ArgumentNullException.ThrowIfNull(ns);
        ns = ns.Replace('\\', '/');
        return ns.StartsWith("//", StringComparison.Ordinal) ? ns : "//./" + ns.TrimStart('/');
    }
}

/// <summary>The operations of <c>IWbemBackupRestore</c> and <c>IWbemBackupRestoreEx</c>.</summary>
public static class BackupRestoreOperation
{
    /// <summary>Writes the CIM database to <paramref name="file"/>, a path on the server.</summary>
    public static WmiOperation<WbemStatus> Backup(string file) => Operations.Status(
        "IWbemBackupRestore::Backup", BackupRestoreOpnum.Backup, new BackupFileRequest(file).Encode);

    /// <summary>
    /// Replaces the CIM database from <paramref name="file"/>, a path on the server, after it disconnected the active clients.
    /// </summary>
    public static WmiOperation<WbemStatus> Restore(string file) => Operations.Status(
        "IWbemBackupRestore::Restore",
        BackupRestoreOpnum.Restore,
        new BackupFileRequest(file, WbemFlags.BackupRestoreForceShutdown).Encode);

    /// <summary>Blocks the calls of the other clients. On <c>IWbemBackupRestoreEx</c> only.</summary>
    public static WmiOperation<WbemStatus> Pause() => Operations.Status(
        "IWbemBackupRestoreEx::Pause", BackupRestoreOpnum.Pause, EmptyRequest.Encode);

    /// <summary>Ends <see cref="Pause"/>.</summary>
    public static WmiOperation<WbemStatus> Resume() => Operations.Status(
        "IWbemBackupRestoreEx::Resume", BackupRestoreOpnum.Resume, EmptyRequest.Encode);
}
