use crate::attribute::{find, find_microsoft};
use crate::{
    Attribute, AttributeKind, Error, Request, Response, Result, Secret, chap_password, eap_message, mschap, random,
    split_eap,
};

/// How the user proves who they are.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Credential {
    /// PAP: the password itself, or a one-time code, hidden with the shared secret. Outside of TLS its protection is as good as
    /// that secret. The answer to a challenge goes this way.
    Password(Secret),
    /// CHAP: a hash of the password, for which the server must know the password itself.
    Chap(Secret),
    /// MS-CHAPv2: the password as Windows has it, and the server proves that it knows it too.
    MsChap2(Secret),
    /// A message of EAP, passed through as it is.
    Eap(Vec<u8>),
    /// Nothing but the name, as when a server sends a code to the user's phone first.
    None,
}

/// How a request proves who the user is, as the filter of a proxy sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    Password,
    Chap,
    /// MS-CHAP, version 1 or 2.
    MsChap,
    Eap,
    None,
}

/// The attributes for a [`Credential`], with new random numbers.
#[derive(Debug)]
pub struct Prepared {
    pub password: Option<Secret>,
    pub attributes: Vec<Attribute>,
    pub check: MsChap2Check,
}

/// What `Access-Accept` must have after MS-CHAPv2; nothing after the others.
#[derive(Debug, Clone, Default)]
pub struct MsChap2Check(Option<String>);

impl Credential {
    pub fn prepare(&self, user: &str) -> Result<Prepared> {
        let mut prepared = Prepared {
            password: None,
            attributes: Vec::new(),
            check: MsChap2Check(None),
        };
        match self {
            Self::Password(password) => prepared.password = Some(password.clone()),
            Self::Chap(password) => {
                let [identifier] = random()?;
                prepared.attributes = chap_password(password, identifier, &random::<16>()?)?.into();
            }
            Self::MsChap2(password) => {
                let [identifier] = random()?;
                let (attributes, expected) = mschap::respond(user, password, identifier, random()?, random()?)?;
                prepared.attributes = attributes.into();
                prepared.check = MsChap2Check(Some(expected));
            }
            Self::Eap(message) => prepared.attributes = split_eap(message)?,
            Self::None => {}
        }
        Ok(prepared)
    }
}

impl MsChap2Check {
    /// For an `Access-Accept`.
    pub fn check(&self, response: &Response) -> Result<()> {
        let Some(expected) = &self.0 else {
            return Ok(());
        };
        match mschap::check_success(&response.attributes, expected) {
            Some(true) => Ok(()),
            Some(false) => Err(Error::ServerNotAuthenticated {
                reason: "its MS-CHAP2-Success is wrong",
            }),
            None => Err(Error::ServerNotAuthenticated {
                reason: "there is no MS-CHAP2-Success",
            }),
        }
    }
}

/// How `request` proves who the user is.
pub fn method(request: &Request) -> Method {
    let attributes = &request.attributes;
    if eap_message(attributes).is_some() {
        Method::Eap
    } else if [1, mschap::RESPONSE]
        .iter()
        .any(|kind| find_microsoft(attributes, *kind).is_some())
    {
        Method::MsChap
    } else if find(attributes, AttributeKind::CHAP_PASSWORD).is_some() {
        Method::Chap
    } else if request.password.is_some() {
        Method::Password
    } else {
        Method::None
    }
}
