namespace Devolutions.IronLdap.Pdu;

/// <summary>
/// The OIDs of the Active Directory controls (MS-ADTS 3.1.1.3.4.1). Paged results, server-side sorting and virtual list
/// views, which it implements from RFCs, are in <see cref="ControlOids"/>.
/// </summary>
public static class AdControlOids
{
    /// <summary><c>LDAP_SERVER_CROSSDOM_MOVE_TARGET_OID</c>.</summary>
    public const string CrossDomainMoveTarget = "1.2.840.113556.1.4.521";

    /// <summary><c>LDAP_SERVER_DIRSYNC_OID</c>.</summary>
    public const string DirSync = "1.2.840.113556.1.4.841";

    /// <summary><c>LDAP_SERVER_DOMAIN_SCOPE_OID</c>.</summary>
    public const string DomainScope = "1.2.840.113556.1.4.1339";

    /// <summary><c>LDAP_SERVER_EXTENDED_DN_OID</c>.</summary>
    public const string ExtendedDn = "1.2.840.113556.1.4.529";

    /// <summary><c>LDAP_SERVER_GET_STATS_OID</c>.</summary>
    public const string GetStats = "1.2.840.113556.1.4.970";

    /// <summary><c>LDAP_SERVER_LAZY_COMMIT_OID</c>.</summary>
    public const string LazyCommit = "1.2.840.113556.1.4.619";

    /// <summary><c>LDAP_SERVER_PERMISSIVE_MODIFY_OID</c>.</summary>
    public const string PermissiveModify = "1.2.840.113556.1.4.1413";

    /// <summary><c>LDAP_SERVER_NOTIFICATION_OID</c>.</summary>
    public const string Notification = "1.2.840.113556.1.4.528";

    /// <summary><c>LDAP_SERVER_SD_FLAGS_OID</c>.</summary>
    public const string SdFlags = "1.2.840.113556.1.4.801";

    /// <summary><c>LDAP_SERVER_SEARCH_OPTIONS_OID</c>.</summary>
    public const string SearchOptions = "1.2.840.113556.1.4.1340";

    /// <summary><c>LDAP_SERVER_SHOW_DELETED_OID</c>.</summary>
    public const string ShowDeleted = "1.2.840.113556.1.4.417";

    /// <summary><c>LDAP_SERVER_TREE_DELETE_OID</c>.</summary>
    public const string TreeDelete = "1.2.840.113556.1.4.805";

    /// <summary><c>LDAP_SERVER_VERIFY_NAME_OID</c>.</summary>
    public const string VerifyName = "1.2.840.113556.1.4.1338";

    /// <summary><c>LDAP_SERVER_ASQ_OID</c>.</summary>
    public const string Asq = "1.2.840.113556.1.4.1504";

    /// <summary><c>LDAP_SERVER_QUOTA_CONTROL_OID</c>.</summary>
    public const string Quota = "1.2.840.113556.1.4.1852";

    /// <summary>
    /// <c>LDAP_SERVER_RANGE_OPTION_OID</c>: Not a control: advertised in <c>supportedControl</c> to signal range
    /// retrieval of multivalued attributes.
    /// </summary>
    public const string RangeOption = "1.2.840.113556.1.4.802";

    /// <summary><c>LDAP_SERVER_SHUTDOWN_NOTIFY_OID</c>.</summary>
    public const string ShutdownNotify = "1.2.840.113556.1.4.1907";

    /// <summary><c>LDAP_SERVER_FORCE_UPDATE_OID</c>.</summary>
    public const string ForceUpdate = "1.2.840.113556.1.4.1974";

    /// <summary><c>LDAP_SERVER_RANGE_RETRIEVAL_NOERR_OID</c>.</summary>
    public const string RangeRetrievalNoErr = "1.2.840.113556.1.4.1948";

    /// <summary><c>LDAP_SERVER_RODC_DCPROMO_OID</c>.</summary>
    public const string RodcDcpromo = "1.2.840.113556.1.4.1341";

    /// <summary><c>LDAP_SERVER_DN_INPUT_OID</c>.</summary>
    public const string DnInput = "1.2.840.113556.1.4.2026";

    /// <summary><c>LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID</c>.</summary>
    public const string ShowDeactivatedLink = "1.2.840.113556.1.4.2065";

    /// <summary><c>LDAP_SERVER_SHOW_RECYCLED_OID</c>.</summary>
    public const string ShowRecycled = "1.2.840.113556.1.4.2064";

    /// <summary></summary>
    public const string PolicyHintsDeprecated = "1.2.840.113556.1.4.2066";

    /// <summary><c>LDAP_SERVER_DIRSYNC_EX_OID</c>.</summary>
    public const string DirSyncEx = "1.2.840.113556.1.4.2090";

    /// <summary><c>LDAP_SERVER_UPDATE_STATS_OID</c>.</summary>
    public const string UpdateStats = "1.2.840.113556.1.4.2205";

    /// <summary><c>LDAP_SERVER_TREE_DELETE_EX_OID</c>.</summary>
    public const string TreeDeleteEx = "1.2.840.113556.1.4.2204";

    /// <summary></summary>
    public const string SearchHints = "1.2.840.113556.1.4.2206";

    /// <summary><c>LDAP_SERVER_EXPECTED_ENTRY_COUNT_OID</c>.</summary>
    public const string ExpectedEntryCount = "1.2.840.113556.1.4.2211";

    /// <summary></summary>
    public const string PolicyHints = "1.2.840.113556.1.4.2239";

    /// <summary><c>LDAP_SERVER_SET_OWNER_OID</c>.</summary>
    public const string SetOwner = "1.2.840.113556.1.4.2255";

    /// <summary><c>LDAP_SERVER_BYPASS_QUOTA_OID</c>.</summary>
    public const string BypassQuota = "1.2.840.113556.1.4.2256";

    /// <summary><c>LDAP_SERVER_LINK_TTL_OID</c>.</summary>
    public const string LinkTtl = "1.2.840.113556.1.4.2309";

    /// <summary><c>LDAP_SERVER_SET_CORRELATION_ID_OID</c>.</summary>
    public const string SetCorrelationId = "1.2.840.113556.1.4.2330";

    /// <summary><c>LDAP_SERVER_THREAD_TRACE_OVERRIDE_OID</c>.</summary>
    public const string ThreadTraceOverride = "1.2.840.113556.1.4.2354";

    /// <summary>Search hint "Require Sort Index" of <see cref="SearchHints"/>.</summary>
    public const string RequireSortIndexHint = "1.2.840.113556.1.4.2207";

    /// <summary>Search hint "Soft Size Limit" of <see cref="SearchHints"/>.</summary>
    public const string SoftSizeLimitHint = "1.2.840.113556.1.4.2210";
}

/// <summary>
/// Capabilities advertised in the rootDSE <c>supportedCapabilities</c> attribute (MS-ADTS 3.1.1.3.4.3).
/// </summary>
public static class AdCapabilities
{
    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_OID</c>.</summary>
    public const string ActiveDirectory = "1.2.840.113556.1.4.800";

    /// <summary>
    /// <c>LDAP_CAP_ACTIVE_DIRECTORY_LDAP_INTEG_OID</c>: A client can bind again on a connection with a SASL security
    /// layer (MS-ADTS 5.1.1.1.2).
    /// </summary>
    public const string ActiveDirectoryLdapInteg = "1.2.840.113556.1.4.1791";

    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_V51_OID</c>.</summary>
    public const string ActiveDirectoryV51 = "1.2.840.113556.1.4.1670";

    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_ADAM_DIGEST_OID</c>.</summary>
    public const string ActiveDirectoryAdamDigest = "1.2.840.113556.1.4.1880";

    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_ADAM_OID</c>.</summary>
    public const string ActiveDirectoryAdam = "1.2.840.113556.1.4.1851";

    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_PARTIAL_SECRETS_OID</c>.</summary>
    public const string ActiveDirectoryPartialSecrets = "1.2.840.113556.1.4.1920";

    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_V60_OID</c>.</summary>
    public const string ActiveDirectoryV60 = "1.2.840.113556.1.4.1935";

    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_V61_R2_OID</c>.</summary>
    public const string ActiveDirectoryV61R2 = "1.2.840.113556.1.4.2080";

    /// <summary><c>LDAP_CAP_ACTIVE_DIRECTORY_W8_OID</c>.</summary>
    public const string ActiveDirectoryW8 = "1.2.840.113556.1.4.2237";
}
