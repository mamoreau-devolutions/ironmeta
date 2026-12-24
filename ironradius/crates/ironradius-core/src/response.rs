use core::time::Duration;

use crate::attribute::find;
use crate::{Attribute, AttributeKind, Code, Protected, mschap, text, u32_value};

/// What a server answers, readable: the shared secret hides nothing in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub code: Code,
    pub attributes: Vec<Attribute>,
    /// The keys and passwords in it.
    pub protected: Vec<Protected>,
}

impl Response {
    pub fn new(code: Code) -> Self {
        Self {
            code,
            attributes: Vec::new(),
            protected: Vec::new(),
        }
    }

    /// The value of the first attribute of this kind.
    pub fn get(&self, kind: AttributeKind) -> Option<&[u8]> {
        find(&self.attributes, kind)
    }

    /// `Reply-Message`, for the user: the question of a challenge, or why the login failed.
    pub fn reply_message(&self) -> Option<String> {
        text(&self.attributes, AttributeKind::REPLY_MESSAGE)
    }

    /// `State`, which the next request of the same login gives back.
    pub fn state(&self) -> Option<&[u8]> {
        self.get(AttributeKind::STATE)
    }

    /// `Prompt`: whether the answer to a challenge may be shown while it is typed. It may not when the server does not say.
    pub fn may_echo(&self) -> bool {
        u32_value(&self.attributes, AttributeKind::PROMPT) == Some(1)
    }

    /// `Session-Timeout`: how long an accepted session may last, or how long the user may take to answer a challenge.
    pub fn session_timeout(&self) -> Option<Duration> {
        u32_value(&self.attributes, AttributeKind::SESSION_TIMEOUT).map(|seconds| Duration::from_secs(seconds.into()))
    }

    /// `MS-CHAP-Error` of a refusal: see [`mschap::error`].
    pub fn mschap_error(&self) -> Option<String> {
        mschap::error(&self.attributes)
    }
}
