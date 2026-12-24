using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Interfaces.Accounts.SecurityAccountManager;

namespace Devolutions.IronMsrpc.Interfaces.Accounts;

public sealed partial class SamClient
{
    /// <summary>
    /// Changes the password of a user, who knows the old one: <c>SamrUnicodeChangePasswordUser4</c>, and
    /// <c>SamrUnicodeChangePasswordUser2</c> for a server that does not have it, if that is allowed.
    /// </summary>
    /// <remarks>
    /// The connection may be of anyone, because the old password proves the right to change it: this works for a password
    /// that has expired or has to be changed at the next logon, with which the user cannot log in. Domain controllers
    /// take the call from an anonymous connection too; other computers do not by default, and need the login of another
    /// account.
    /// <para>
    /// Use an encrypted connection when there is one. On another, such as an anonymous one, someone who records the call
    /// can try old passwords on it for as long as they like.
    /// </para>
    /// </remarks>
    /// <param name="user">The name of an account of this server, without a domain.</param>
    /// <param name="oldPassword">The password that the user has.</param>
    /// <param name="newPassword">
    /// The new one, of <see cref="EncryptedPassword.MaxLength"/> characters at most.
    /// </param>
    /// <param name="allowOlderServers">
    /// What to do with a server that does not have the call with AES, which Windows got with its updates of July 2021. If
    /// true, the password is sent with RC4 and DES, whose key is a hash of the old one: only over a connection that is
    /// encrypted itself, and never on another. If false, it is not changed.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls; the password may have changed then.</param>
    /// <returns>Which of the calls changed it.</returns>
    /// <exception cref="PasswordChangeException">The server refused, or is too old.</exception>
    public async Task<PasswordChange> ChangePasswordAsync(
        string user,
        string oldPassword,
        string newPassword,
        bool allowOlderServers = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(oldPassword);
        ArgumentNullException.ThrowIfNull(newPassword);
        var change = PasswordChange.Aes;
        uint status;
        try
        {
            var encrypted = EncryptedPassword.EncryptWithOldPassword(newPassword, oldPassword);
            status = await Rpc.CallAsync(ChangePasswordUser4, (null, user, encrypted), cancellationToken)
                .ConfigureAwait(false);
        }
        catch (RpcException e) when (e is { Error: RpcError.Fault, Status: RpcStatus.NcaSOpRngError })
        {
            // An answer that somebody forged cannot bring the older call in the open.
            if (!allowOlderServers || !(Rpc.IsTransportEncrypted || Rpc.AuthLevel == AuthLevel.PacketPrivacy))
            {
                throw new PasswordChangeException(
                    allowOlderServers ? PasswordChangeRefusal.NotEncrypted : PasswordChangeRefusal.OlderServer,
                    e.Error,
                    e.Status);
            }

            change = PasswordChange.Rc4;
            var encrypted = LegacyEncryptedPassword.Encrypt(newPassword, oldPassword);
            status = await Rpc.CallAsync(
                ChangePasswordUser2,
                (null, user, encrypted.NewPassword, encrypted.OldHash, 0, null, null),
                cancellationToken).ConfigureAwait(false);
        }

        if (PasswordChangeException.RefusalOf(status) is not { } refusal)
        {
            RpcException.ThrowIfFailed(
                change == PasswordChange.Aes ? ChangePasswordUser4.Name : ChangePasswordUser2.Name, status);
            return change;
        }

        int? minimum = null;
        if (refusal == PasswordChangeRefusal.Restricted
            && await FindMinimumLengthAsync(cancellationToken).ConfigureAwait(false) is { } length
            && newPassword.Length < length)
        {
            (refusal, minimum) = (PasswordChangeRefusal.TooShort, length);
        }

        throw new PasswordChangeException(refusal, RpcError.Status, status, minimum);
    }

    /// <summary>What the server asks of a password, which needs no handle.</summary>
    public async Task<PasswordRules> GetPasswordRulesAsync(CancellationToken cancellationToken = default)
    {
        var (rules, status) = await Rpc.CallAsync(GetPasswordRules, null, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(GetPasswordRules.Name, status);
        return rules;
    }

    /// <summary>Null when the server does not tell it, which is no reason to hide that it refused a password.</summary>
    private async Task<int?> FindMinimumLengthAsync(CancellationToken cancellationToken)
    {
        try
        {
            return (await GetPasswordRulesAsync(cancellationToken).ConfigureAwait(false)).MinimumLength;
        }
        catch (Exception e) when (e is RpcException or WireFormatException)
        {
            return null;
        }
    }
}
