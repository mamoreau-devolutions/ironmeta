use core::fmt;

use ironmsrpc_pdu::{AuthLevel, status as fault};
use ironmsrpc_tokio::{Error, Result, Transport};

use crate::stubs::{
    change_password2_stub, change_password4_stub, get_password_rules_response, get_password_rules_stub,
};
use crate::{
    EncryptedPassword, LegacyEncryptedPassword, OPNUM_GET_DOMAIN_PASSWORD_INFORMATION,
    OPNUM_UNICODE_CHANGE_PASSWORD_USER2, OPNUM_UNICODE_CHANGE_PASSWORD_USER4, PasswordRules, SamClient, status,
    status_response,
};

/// What [`SamClient::change_password`] does with a server that does not have the call with AES, which Windows got with its
/// updates of July 2021.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OlderServers {
    /// The password is not changed.
    #[default]
    Refuse,
    /// The password is sent with RC4 and DES, whose key is a hash of the old one: only over a connection that is
    /// encrypted itself, and never on another.
    Allow,
}

/// How a password was changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasswordChange {
    /// With `SamrUnicodeChangePasswordUser4`.
    Aes,
    /// With `SamrUnicodeChangePasswordUser2`, which is for older servers.
    Rc4,
}

/// Why a password was not changed.
#[derive(Debug)]
#[non_exhaustive]
pub enum PasswordChangeError {
    /// The old password is wrong, or there is no such user: the server does not tell which. It counts as a failed login.
    WrongPassword,
    /// The new password is shorter than the server allows. `minimum` is in characters, when the server tells it.
    TooShort { minimum: Option<u16> },
    /// The new password is one of the last ones.
    InHistory,
    /// The last change was too short a time ago.
    TooRecent,
    /// The new password is against the rules of the server, which does not tell more. Windows answers this for a password
    /// that is too simple, for one of the last ones and for a change too soon after the last one.
    Restricted,
    /// The new password has characters that it may not have.
    IllFormed,
    /// The account is locked out after too many wrong passwords.
    LockedOut,
    /// The account is disabled.
    Disabled,
    /// The user may not change the password.
    NotAllowed,
    /// The server does not have the call with AES, and [`OlderServers::Refuse`] was asked for.
    OlderServer,
    /// The server does not have the call with AES, and this connection is not encrypted. The older call was not sent.
    NotEncrypted,
    /// The call failed for another reason. The password may have changed if the connection broke.
    Call(Error),
}

impl fmt::Display for PasswordChangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::WrongPassword => "the old password is wrong, or there is no such user",
            Self::TooShort { minimum: Some(minimum) } => {
                return write!(f, "the new password has less than {minimum} characters");
            }
            Self::TooShort { minimum: None } => "the new password is too short",
            Self::InHistory => "the new password is one of the last ones",
            Self::TooRecent => "the password was changed too short a time ago",
            Self::Restricted => {
                "the server refuses the new password: too simple, one of the last ones, or too soon after the last change"
            }
            Self::IllFormed => "the new password has characters that it may not have",
            Self::LockedOut => "the account is locked out",
            Self::Disabled => "the account is disabled",
            Self::NotAllowed => "the user may not change the password",
            Self::OlderServer => "the server is too old to change a password with AES",
            Self::NotEncrypted => {
                "the server is too old to change a password with AES, and the connection is not encrypted"
            }
            Self::Call(error) => return error.fmt(f),
        })
    }
}

impl core::error::Error for PasswordChangeError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Call(error) => error.source(),
            _ => None,
        }
    }
}

impl From<Error> for PasswordChangeError {
    fn from(error: Error) -> Self {
        Self::Call(error)
    }
}

impl<T: Transport> SamClient<T> {
    /// Changes the password of a user, who knows the old one: `SamrUnicodeChangePasswordUser4`, and
    /// `SamrUnicodeChangePasswordUser2` for a server that does not have it, when `older` allows that.
    ///
    /// `user` is the name of an account of this server, without a domain. The connection may be of anyone, because the old
    /// password proves the right to change it: this works for a password that has expired or has to be changed at the next
    /// logon, with which the user cannot log in. Domain controllers take the call from an anonymous connection too;
    /// other computers do not by default, and need the login of another account.
    ///
    /// Use an encrypted connection when there is one. On another, such as an anonymous one, someone who records the call
    /// can try old passwords on it for as long as they like.
    ///
    /// # Errors
    ///
    /// What the server refuses has its own [`PasswordChangeError`].
    pub async fn change_password(
        &self,
        user: &str,
        old: &str,
        new: &str,
        older: OlderServers,
    ) -> core::result::Result<PasswordChange, PasswordChangeError> {
        let encrypted = EncryptedPassword::encrypt_with_old_password(new, old).map_err(Error::from)?;
        let answer = self
            .call(OPNUM_UNICODE_CHANGE_PASSWORD_USER4, |s| {
                change_password4_stub(s, user, &encrypted)
            })
            .await;
        let (change, (syntax, stub)) = match answer {
            Err(Error::Fault {
                status: fault::NCA_S_OP_RNG_ERROR,
                ..
            }) => {
                if older == OlderServers::Refuse {
                    return Err(PasswordChangeError::OlderServer);
                }
                // An answer that somebody forged cannot bring this in the open.
                if !self.is_encrypted() {
                    return Err(PasswordChangeError::NotEncrypted);
                }
                let encrypted = LegacyEncryptedPassword::encrypt(new, old).map_err(Error::from)?;
                let answer = self
                    .call(OPNUM_UNICODE_CHANGE_PASSWORD_USER2, |s| {
                        change_password2_stub(s, user, &encrypted)
                    })
                    .await?;
                (PasswordChange::Rc4, answer)
            }
            answer => (PasswordChange::Aes, answer?),
        };
        Err(match status_response(syntax, &stub).map_err(Error::from)? {
            status::SUCCESS => return Ok(change),
            status::WRONG_PASSWORD => PasswordChangeError::WrongPassword,
            status::PASSWORD_RESTRICTION => match self.password_rules().await {
                Ok(rules) if new.encode_utf16().count() < usize::from(rules.min_length) => {
                    PasswordChangeError::TooShort {
                        minimum: Some(rules.min_length),
                    }
                }
                _ => PasswordChangeError::Restricted,
            },
            status::PWD_TOO_SHORT => PasswordChangeError::TooShort { minimum: None },
            status::PWD_HISTORY_CONFLICT => PasswordChangeError::InHistory,
            status::PWD_TOO_RECENT => PasswordChangeError::TooRecent,
            status::ILL_FORMED_PASSWORD => PasswordChangeError::IllFormed,
            status::ACCOUNT_LOCKED_OUT => PasswordChangeError::LockedOut,
            status::ACCOUNT_DISABLED => PasswordChangeError::Disabled,
            status::ACCOUNT_RESTRICTION => PasswordChangeError::NotAllowed,
            status => PasswordChangeError::Call(Error::Status {
                operation: match change {
                    PasswordChange::Aes => "SamrUnicodeChangePasswordUser4",
                    PasswordChange::Rc4 => "SamrUnicodeChangePasswordUser2",
                },
                status,
            }),
        })
    }

    /// `SamrGetDomainPasswordInformation`: what the server asks of a password, which needs no handle.
    pub async fn password_rules(&self) -> Result<PasswordRules> {
        let (syntax, stub) = self
            .call(OPNUM_GET_DOMAIN_PASSWORD_INFORMATION, get_password_rules_stub)
            .await?;
        match get_password_rules_response(syntax, &stub)? {
            (rules, status::SUCCESS) => Ok(rules),
            (_, status) => Err(Error::Status {
                operation: "SamrGetDomainPasswordInformation",
                status,
            }),
        }
    }

    fn is_encrypted(&self) -> bool {
        self.rpc().is_transport_encrypted() || self.rpc().association().auth_level() == AuthLevel::PKT_PRIVACY
    }
}
