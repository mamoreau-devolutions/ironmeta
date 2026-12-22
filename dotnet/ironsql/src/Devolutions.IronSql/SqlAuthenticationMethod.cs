namespace Devolutions.IronSql;

/// <summary>How a connection string says to log in: SqlClient's methods, and those that choose a Windows package.</summary>
public enum SqlAuthenticationMethod
{
    /// <summary>What the other keywords say.</summary>
    NotSpecified,

    /// <summary>A login of the server, with a password.</summary>
    SqlPassword,

    /// <summary>Microsoft Entra ID, with a password.</summary>
    ActiveDirectoryPassword,

    /// <summary>Microsoft Entra ID, as the user of the session.</summary>
    ActiveDirectoryIntegrated,

    /// <summary>Microsoft Entra ID, signing in in a browser.</summary>
    ActiveDirectoryInteractive,

    /// <summary>Microsoft Entra ID, as an application.</summary>
    ActiveDirectoryServicePrincipal,

    /// <summary>Microsoft Entra ID, with a code to enter on another device.</summary>
    ActiveDirectoryDeviceCodeFlow,

    /// <summary>Microsoft Entra ID, as the Azure resource this runs on.</summary>
    ActiveDirectoryManagedIdentity,

    /// <summary>Another name of <see cref="ActiveDirectoryManagedIdentity"/>.</summary>
    ActiveDirectoryMSI,

    /// <summary>Microsoft Entra ID, with what the environment has.</summary>
    ActiveDirectoryDefault,

    /// <summary>Microsoft Entra ID, with the token of a Kubernetes workload.</summary>
    ActiveDirectoryWorkloadIdentity,

    /// <summary>A Windows login, with Kerberos or else NTLM.</summary>
    Negotiate,

    /// <summary>A Windows login with Kerberos.</summary>
    Kerberos,

    /// <summary>A Windows login with NTLM.</summary>
    Ntlm,
}
