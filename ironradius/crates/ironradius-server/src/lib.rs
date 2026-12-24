#![doc = include_str!("../README.md")]

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use ironradius_core::{
    Attribute, AttributeKind, Code, Protected, Request, Response, Secret, VENDOR_MICROSOFT, mschap, random, text,
    verify_chap,
};
use ironradius_tokio::{Handler, Peer};
use tokio::time::{Duration, sleep};

/// A question after the password, as MFA servers ask it.
#[derive(Debug, Clone)]
pub struct Question {
    /// The `Reply-Message`.
    pub message: String,
    pub answer: Secret,
}

#[derive(Debug, Clone)]
pub struct User {
    pub password: Secret,
    /// Asked one after the other.
    pub questions: Vec<Question>,
    /// What `Access-Accept` has.
    pub attributes: Vec<Attribute>,
    pub protected: Vec<Protected>,
}

impl User {
    pub fn new(password: impl Into<Secret>) -> Self {
        Self {
            password: password.into(),
            questions: Vec::new(),
            attributes: Vec::new(),
            protected: Vec::new(),
        }
    }

    /// Asks this after the password, and after the questions before it.
    #[must_use]
    pub fn with_question(mut self, message: impl Into<String>, answer: impl Into<Secret>) -> Self {
        self.questions.push(Question {
            message: message.into(),
            answer: answer.into(),
        });
        self
    }
}

/// Logins that wait for an answer: more are not kept.
const MAX_LOGINS: usize = 1000;

/// Knows its users by PAP, CHAP and MS-CHAPv2, asks its questions, and keeps what it was told.
#[derive(Default)]
pub struct TestServer {
    users: HashMap<String, User>,
    /// By `State`: the user, and the number of the question.
    logins: Mutex<HashMap<Vec<u8>, (String, usize)>>,
    requests: Mutex<Vec<Request>>,
    ignore: Mutex<u32>,
    delay: Duration,
}

impl TestServer {
    pub fn new(users: impl IntoIterator<Item = (String, User)>) -> Self {
        Self {
            users: users.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Takes so long for each answer.
    #[must_use]
    pub fn with_delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// Does not answer the next requests.
    pub fn ignore_next(&self, count: u32) {
        *self.ignore.lock().unwrap_or_else(PoisonError::into_inner) = count;
    }

    /// The requests so far, those that got no answer too. A repeated packet is there once.
    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap_or_else(PoisonError::into_inner).clone()
    }

    fn log_in(&self, request: &Request) -> ironradius_core::Result<Response> {
        let reject = || Response::new(Code::ACCESS_REJECT);
        let name = text(&request.attributes, AttributeKind::USER_NAME).unwrap_or_default();
        let Some(user) = self.users.get(&name) else {
            return Ok(reject());
        };
        let mut accept = Response::new(Code::ACCESS_ACCEPT);
        let next = if let Some(state) = request.get(AttributeKind::STATE) {
            // Each State counts once.
            let login = self.logins.lock().unwrap_or_else(PoisonError::into_inner).remove(state);
            let Some((_, index)) = login.filter(|(login, _)| *login == name) else {
                return Ok(reject());
            };
            if request.password.as_ref() != Some(&user.questions[index].answer) {
                return Ok(reject());
            }
            index + 1
        } else {
            let attributes = &request.attributes;
            let is_right = if let Some(success) = mschap::verify(attributes, &name, &user.password)? {
                accept.attributes.extend(success.clone());
                success.is_some()
            } else if let Some(is_right) = verify_chap(attributes, &user.password) {
                is_right
            } else {
                request.password.as_ref() == Some(&user.password)
            };
            if !is_right {
                let mut reject = reject();
                let error = b"\x01E=691 R=0 C=00000000000000000000000000000000 V=3";
                reject
                    .attributes
                    .push(Attribute::vendor(VENDOR_MICROSOFT, mschap::ERROR, error)?);
                return Ok(reject);
            }
            0
        };
        let Some(question) = user.questions.get(next) else {
            accept.attributes.extend(user.attributes.iter().cloned());
            accept.protected.clone_from(&user.protected);
            return Ok(accept);
        };
        let state = random::<16>()?;
        let mut logins = self.logins.lock().unwrap_or_else(PoisonError::into_inner);
        if logins.len() >= MAX_LOGINS {
            logins.clear();
        }
        logins.insert(state.to_vec(), (name, next));
        let mut challenge = Response::new(Code::ACCESS_CHALLENGE);
        challenge.attributes = vec![
            Attribute::new(AttributeKind::REPLY_MESSAGE, question.message.as_str())?,
            Attribute::new(AttributeKind::STATE, state)?,
        ];
        Ok(challenge)
    }
}

impl Handler for TestServer {
    async fn handle(&self, _: &Peer, request: Request) -> Option<Response> {
        self.requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.clone());
        {
            let mut ignore = self.ignore.lock().unwrap_or_else(PoisonError::into_inner);
            if *ignore > 0 {
                *ignore -= 1;
                return None;
            }
        }
        sleep(self.delay).await;
        if request.code == Code::ACCOUNTING_REQUEST {
            return Some(Response::new(Code::ACCOUNTING_RESPONSE));
        }
        self.log_in(&request).ok()
    }
}
