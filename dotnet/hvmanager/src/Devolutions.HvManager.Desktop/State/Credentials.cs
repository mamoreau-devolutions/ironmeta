using System.Runtime.InteropServices;
using Devolutions.HvManager.Core;

namespace Devolutions.HvManager.Desktop.State;

/// <summary>
/// The passwords that the user lets this computer remember: Windows keeps them, in its Credential Manager. They are never in
/// the preferences. Other systems have no place for them that all of them share, so there the user types the password each
/// time.
/// </summary>
public static partial class Credentials
{
    /// <summary>Whether this computer can remember passwords.</summary>
    public static bool CanSave => OperatingSystem.IsWindows();

    /// <summary>The name that the password of a host is kept under.</summary>
    public static string NameOf(string host)
    {
        ArgumentNullException.ThrowIfNull(host);
        return $"hvmanager:{host.Trim().ToLowerInvariant()}";
    }

    /// <summary>Add the password that is remembered for the host, when the user is the same.</summary>
    public static ServerConnectionConfig Complete(ServerConnectionConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        if (config.UseCurrentUser || config.Password.Length > 0)
        {
            return config;
        }

        if (Find(NameOf(config.Host)) is var (user, password)
            && (config.Username.Length == 0 || config.Username.Equals(user, StringComparison.OrdinalIgnoreCase)))
        {
            return config with { Username = user, Password = password };
        }

        return config;
    }

    /// <summary>The user name and the password that are kept under a name.</summary>
    public static (string User, string Password)? Find(string name)
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        if (!CredRead(name, CredTypeGeneric, 0, out var pointer))
        {
            return null;
        }

        try
        {
            var found = Read(pointer);
            var user = found.UserName == 0 ? "" : Marshal.PtrToStringUni(found.UserName) ?? "";
            var password = found.CredentialBlob == 0 || found.CredentialBlobSize == 0
                ? ""
                : Marshal.PtrToStringUni(found.CredentialBlob, (int)(found.CredentialBlobSize / 2));
            return (user, password);
        }
        finally
        {
            CredFree(pointer);
        }
    }

    /// <summary>Remember a password. An error is what to tell the user.</summary>
    public static string? Save(string name, string user, string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        if (!OperatingSystem.IsWindows())
        {
            return "This system has no place for passwords.";
        }

        var namePointer = Marshal.StringToHGlobalUni(name);
        var userPointer = Marshal.StringToHGlobalUni(user);
        var blob = Marshal.StringToHGlobalUni(password);
        try
        {
            var credential = new CredentialW
            {
                Type = CredTypeGeneric,
                TargetName = namePointer,
                UserName = userPointer,
                CredentialBlobSize = (uint)(password.Length * 2),
                CredentialBlob = blob,
                Persist = CredPersistLocalMachine,
            };
            return CredWrite(in credential, 0) ? null : Marshal.GetPInvokeErrorMessage(Marshal.GetLastPInvokeError());
        }
        finally
        {
            Marshal.FreeHGlobal(namePointer);
            Marshal.FreeHGlobal(userPointer);
            Marshal.ZeroFreeGlobalAllocUnicode(blob);
        }
    }

    private static unsafe CredentialW Read(nint pointer) => *(CredentialW*)pointer;

    private const uint CredTypeGeneric = 1;
    private const uint CredPersistLocalMachine = 2;

    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialW
    {
        public uint Flags;
        public uint Type;
        public nint TargetName;
        public nint Comment;
        public long LastWritten;
        public uint CredentialBlobSize;
        public nint CredentialBlob;
        public uint Persist;
        public uint AttributeCount;
        public nint Attributes;
        public nint TargetAlias;
        public nint UserName;
    }

    [LibraryImport("advapi32.dll", EntryPoint = "CredReadW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredRead(string target, uint type, uint flags, out nint credential);

    [LibraryImport("advapi32.dll", EntryPoint = "CredWriteW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CredWrite(in CredentialW credential, uint flags);

    [LibraryImport("advapi32.dll", EntryPoint = "CredFree")]
    private static partial void CredFree(nint buffer);
}
