use std::collections::BTreeMap;
use std::pin::Pin;

use ironmsrpc_lsa::LsaClient;
use ironmsrpc_tokio::{Error, Result, Transport};

use crate::account::{Account, sids_of};

/// What a call of an [`IdentitySource`] returns.
pub type SourceFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;

/// Something on a machine that runs as an account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The [`kind`](IdentitySource::kind) of its source.
    pub kind: String,
    /// What names it in its source, such as the name of a service or the path of a task.
    pub place: String,
    /// For people.
    pub display_name: String,
    /// The account as it is written there.
    pub account: String,
    /// Whether the machine keeps the password of the account for it.
    pub has_password: bool,
}

/// Something that could not be read or written.
#[derive(Debug)]
pub struct Failure {
    /// The [`kind`](IdentitySource::kind) of the source.
    pub kind: String,
    /// The [`Identity::place`]; empty for the source as a whole.
    pub place: String,
    pub error: Error,
}

/// What a source has.
#[derive(Debug, Default)]
pub struct Identities {
    pub identities: Vec<Identity>,
    /// What the caller may not read, or what was deleted meanwhile.
    pub failures: Vec<Failure>,
}

impl Identities {
    /// The value of a call about `place`, or its refusal by the server, which goes to the failures. Any other error
    /// ends the listing.
    pub fn tolerate<V>(&mut self, kind: &str, place: &str, result: Result<V>) -> Result<Option<V>> {
        match result {
            Ok(value) => Ok(Some(value)),
            Err(error @ (Error::Status { .. } | Error::Fault { .. })) => {
                self.failures.push(Failure {
                    kind: kind.to_owned(),
                    place: place.to_owned(),
                    error,
                });
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }
}

/// A part of a machine that runs things as accounts and keeps their passwords:
/// [`ServiceSource`](crate::ServiceSource), [`TaskSource`](crate::TaskSource), and what others add.
pub trait IdentitySource: Send + Sync {
    /// What it has, such as `service`. No two sources of a call have the same.
    fn kind(&self) -> &str;

    /// Everything that it runs, as whatever account.
    fn identities(&self) -> SourceFuture<'_, Identities>;

    /// Gives `identity`, one of its own, the new password of `account`. It fails when that runs as another account by
    /// now.
    fn set_password<'a>(
        &'a self,
        identity: &'a Identity,
        account: &'a Account,
        password: &'a str,
    ) -> SourceFuture<'a, ()>;

    /// Called once after the passwords, if there was one: for a source that keeps changes back until it is told.
    fn save(&self) -> SourceFuture<'_, ()> {
        Box::pin(async { Ok(()) })
    }
}

/// Where a machine uses an account.
#[derive(Debug, Default)]
pub struct AccountUses {
    pub uses: Vec<Identity>,
    /// What may use the account too, but could not be read; and a lookup of names that failed, whose kind is `account`.
    pub failures: Vec<Failure>,
}

/// Everything in `sources` that runs as `account`.
///
/// Names that are no known spelling of the account go to `lsa`, a connection to the same machine, if there is one and the
/// account has its SID: that finds user principal names that have nothing of the account's name, and tells an account of
/// the machine from one of the domain with the same name.
///
/// A source that fails is a failure in the result, next to what the others have.
pub async fn find_uses<T: Transport>(
    sources: &[&dyn IdentitySource],
    account: &Account,
    lsa: Option<&LsaClient<T>>,
) -> AccountUses {
    let mut found = Identities::default();
    for source in sources {
        match source.identities().await {
            Ok(more) => {
                found.identities.extend(more.identities);
                found.failures.extend(more.failures);
            }
            Err(error) => found.failures.push(Failure {
                kind: source.kind().to_owned(),
                place: String::new(),
                error,
            }),
        }
    }

    // Whether each name that is no known spelling is the account.
    let mut others = BTreeMap::new();
    if let (Some(lsa), Some(sid)) = (lsa, account.sid()) {
        let names = found.identities.iter().map(|identity| &identity.account);
        for name in names.filter(|name| !account.is(name) && !crate::account::is_sid(name)) {
            others.insert(name.clone(), false);
        }
        let names: Vec<String> = others.keys().cloned().collect();
        let sids = if names.is_empty() {
            Ok(Vec::new())
        } else {
            sids_of(lsa, &names).await
        };
        match sids {
            Ok(sids) => {
                for (is_account, other) in others.values_mut().zip(sids) {
                    *is_account = other.as_ref() == Some(sid);
                }
            }
            Err(error) => found.failures.push(Failure {
                kind: "account".to_owned(),
                place: String::new(),
                error,
            }),
        }
    }
    found
        .identities
        .retain(|identity| account.is(&identity.account) || others.get(&identity.account) == Some(&true));
    AccountUses {
        uses: found.identities,
        failures: found.failures,
    }
}

/// Whether [`set_password`] changes anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Says what it would do, and sends nothing.
    DryRun,
    Apply,
}

/// What became of the password of one identity.
#[derive(Debug)]
pub enum Outcome {
    /// Of a dry run.
    WouldChange,
    /// The machine has the new password. What runs keeps on until it is started again.
    Changed,
    /// The machine keeps no password for it, and needs none.
    NoPassword,
    /// The source took the password, and then failed to save its changes: see [`PasswordReport::failures`].
    NotSaved,
    Failed(Error),
}

/// An identity, and what became of its password.
#[derive(Debug)]
pub struct PasswordResult {
    pub identity: Identity,
    pub outcome: Outcome,
}

/// What [`set_password`] did.
#[derive(Debug, Default)]
pub struct PasswordReport {
    /// One for each identity, in their order.
    pub results: Vec<PasswordResult>,
    /// The sources that could not save their changes.
    pub failures: Vec<Failure>,
}

/// Gives the `uses` of an account, from [`find_uses`], its new password. This does not change the password of the account
/// itself: do that first, because the task scheduler checks it.
///
/// A failure does not stop the others.
pub async fn set_password(
    sources: &[&dyn IdentitySource],
    uses: &[Identity],
    account: &Account,
    password: &str,
    mode: Mode,
) -> PasswordReport {
    let mut report = PasswordReport::default();
    for identity in uses {
        let source = sources.iter().find(|source| source.kind() == identity.kind);
        let outcome = match (source, mode) {
            _ if !identity.has_password => Outcome::NoPassword,
            (None, _) => Outcome::Failed(Error::Protocol(format!("no source of the kind {}", identity.kind))),
            (Some(_), Mode::DryRun) => Outcome::WouldChange,
            (Some(source), Mode::Apply) => match source.set_password(identity, account, password).await {
                Ok(()) => Outcome::Changed,
                Err(error) => Outcome::Failed(error),
            },
        };
        report.results.push(PasswordResult {
            identity: identity.clone(),
            outcome,
        });
    }
    for source in sources {
        let changed = |result: &PasswordResult| {
            matches!(result.outcome, Outcome::Changed) && result.identity.kind == source.kind()
        };
        if !report.results.iter().any(changed) {
            continue;
        }
        if let Err(error) = source.save().await {
            for result in report.results.iter_mut().filter(|result| changed(result)) {
                result.outcome = Outcome::NotSaved;
            }
            report.failures.push(Failure {
                kind: source.kind().to_owned(),
                place: String::new(),
                error,
            });
        }
    }
    report
}

/// The error for something that uses another account than when it was listed.
pub(crate) fn changed_meanwhile() -> Error {
    Error::Protocol("it runs as another account by now".into())
}
