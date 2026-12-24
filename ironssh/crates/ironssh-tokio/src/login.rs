//! How a client connects: the questions to the application, and the time it may take.

use core::fmt;
use core::pin::Pin;
use core::time::Duration;

use ironssh_connector::{ClientConnector, Config, ConnectorError, Credentials, Event, HostKey, HostKeyPolicy, Prompt};
use ironssh_connector::{KnownHostStatus, Zeroizing};
use tokio::time::Instant;

use crate::{AddressOrder, Agent, TokioError, TokioResult};

type Answer<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type Callback<Q, T> = Box<dyn FnMut(Q) -> Answer<T> + Send>;

/// A host key for the application to decide on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyQuestion {
    /// The name of the server, from the [`HostKeyPolicy::Ask`].
    pub host: String,
    pub port: u16,
    /// The key, which the server proved to hold.
    pub key: HostKey,
    /// What the known hosts say of it.
    pub status: KnownHostStatus,
    /// The line of the `known_hosts` file behind the status, from 1
    /// ([`KnownHosts::line_number`](crate::KnownHosts::line_number)).
    pub line: Option<usize>,
}

/// The questions of the server, `keyboard-interactive`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptQuestion {
    /// A title, often empty.
    pub name: String,
    /// A text to show, often empty.
    pub instruction: String,
    /// The questions, possibly none; the answer to one without echo is to be hidden.
    pub prompts: Vec<Prompt>,
}

/// How a client connects ([`Client::connect_with`](crate::Client::connect_with)): the configuration of the protocol, and what
/// the client does around it. The callbacks may ask the user: the time that they take does not count for the
/// [`timeout`](Self::timeout). They are dropped with the attempt when the caller gives it up.
pub struct ConnectOptions {
    pub(crate) config: Config,
    pub(crate) agent: Option<Agent>,
    pub(crate) address_order: AddressOrder,
    pub(crate) tcp_keepalive: Option<Duration>,
    pub(crate) callbacks: Callbacks,
    limit: Option<Duration>,
}

#[derive(Default)]
pub(crate) struct Callbacks {
    host_key: Option<Callback<HostKeyQuestion, bool>>,
    password: Option<Callback<usize, Option<Zeroizing<String>>>>,
    prompts: Option<Callback<PromptQuestion, Option<Vec<Zeroizing<String>>>>>,
}

impl fmt::Debug for ConnectOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectOptions")
            .field("config", &self.config)
            .field("agent", &self.agent)
            .field("limit", &self.limit)
            .finish_non_exhaustive()
    }
}

impl ConnectOptions {
    /// How long connecting and logging in may take, unless [`timeout`](Self::timeout) says otherwise.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

    pub fn new(config: Config) -> Self {
        Self {
            config,
            agent: None,
            callbacks: Callbacks::default(),
            limit: Some(Self::DEFAULT_TIMEOUT),
            address_order: AddressOrder::System,
            tcp_keepalive: None,
        }
    }

    /// Whether the IPv4 or the IPv6 addresses of the host are tried first.
    #[must_use]
    pub fn address_order(mut self, order: AddressOrder) -> Self {
        self.address_order = order;
        self
    }

    /// Has the system check the TCP connection after this time without traffic, and again as often, for routers that forget
    /// idle connections. `None`, the default, and zero for never. [`Config::keepalive_interval`] is the one of SSH, which also
    /// notices a server that no longer answers.
    #[must_use]
    pub fn tcp_keepalive(mut self, interval: impl Into<Option<Duration>>) -> Self {
        self.tcp_keepalive = interval.into();
        self
    }

    /// How long connecting and logging in may take, without the time spent in the callbacks and in the agent; `None` for no
    /// limit.
    #[must_use]
    pub fn timeout(mut self, limit: impl Into<Option<Duration>>) -> Self {
        self.limit = limit.into();
        self
    }

    /// Tries the keys of an SSH agent for `publickey`, after [`Credentials::private_keys`].
    #[must_use]
    pub fn agent(mut self, agent: Agent) -> Self {
        self.agent = Some(agent);
        self
    }

    /// Decides on the server's host key, before any credential is sent. Required by [`HostKeyPolicy::Ask`], the only policy
    /// that uses it.
    #[must_use]
    pub fn on_host_key<F, A>(mut self, mut decide: F) -> Self
    where
        F: FnMut(HostKeyQuestion) -> A + Send + 'static,
        A: Future<Output = bool> + Send + 'static,
    {
        self.callbacks.host_key = Some(Box::new(move |question| Box::pin(decide(question))));
        self
    }

    /// Asks for the password when there is none, or when the server refused it, with the number of the attempt, from 1. `None`
    /// gives the method up. [`Config::max_password_attempts`] is how often at most.
    #[must_use]
    pub fn on_password<F, A>(mut self, mut ask: F) -> Self
    where
        F: FnMut(usize) -> A + Send + 'static,
        A: Future<Output = Option<Zeroizing<String>>> + Send + 'static,
    {
        self.config.ask_password = true;
        self.callbacks.password = Some(Box::new(move |attempt| Box::pin(ask(attempt))));
        self
    }

    /// Answers the questions of `keyboard-interactive`, in order. `None` gives the method up. Without it, the hidden prompts
    /// get [`Credentials::password`], and the others the user name.
    #[must_use]
    pub fn on_prompts<F, A>(mut self, mut ask: F) -> Self
    where
        F: FnMut(PromptQuestion) -> A + Send + 'static,
        A: Future<Output = Option<Vec<Zeroizing<String>>>> + Send + 'static,
    {
        self.config.ask_prompts = true;
        self.callbacks.prompts = Some(Box::new(move |question| Box::pin(ask(question))));
        self
    }

    pub(crate) fn start_timer(&self) -> LoginTimer {
        LoginTimer {
            limit: self.limit.unwrap_or(Duration::MAX),
            deadline: self.limit.and_then(|limit| Instant::now().checked_add(limit)),
        }
    }

    /// Adds the keys of the agent to those to try.
    pub(crate) async fn list_agent_keys(&mut self, timer: &mut LoginTimer) -> TokioResult<()> {
        if let Some(agent) = &mut self.agent {
            let Credentials { external_keys, .. } = &mut self.config.credentials;
            for identity in timer.ask(agent.identities()).await? {
                if !external_keys.contains(&identity.public_key) {
                    external_keys.push(identity.public_key);
                }
            }
        }
        Ok(())
    }
}

impl From<Config> for ConnectOptions {
    fn from(config: Config) -> Self {
        Self::new(config)
    }
}

/// The time that a login may take. It stands still while the application is asked.
#[derive(Debug)]
pub(crate) struct LoginTimer {
    limit: Duration,
    deadline: Option<Instant>,
}

impl LoginTimer {
    /// Waits for the network.
    pub(crate) async fn run<T>(&self, operation: impl Future<Output = TokioResult<T>>) -> TokioResult<T> {
        match self.deadline {
            Some(deadline) => tokio::time::timeout_at(deadline, operation)
                .await
                .unwrap_or(Err(TokioError::Timeout { limit: self.limit })),
            None => operation.await,
        }
    }

    /// Waits for the application.
    pub(crate) async fn ask<T>(&mut self, question: impl Future<Output = T>) -> T {
        let asked = Instant::now();
        let answer = question.await;
        self.deadline = self.deadline.and_then(|deadline| deadline.checked_add(asked.elapsed()));
        answer
    }
}

/// Something that the connector asks the application.
#[derive(Debug)]
pub(crate) enum Question {
    HostKey {
        key: Box<HostKey>,
        status: KnownHostStatus,
        line: Option<usize>,
    },
    Password {
        attempt: usize,
    },
    Prompts(PromptQuestion),
}

impl Question {
    /// The event back when it asks nothing.
    pub(crate) fn from_event(event: Event) -> Result<Self, Event> {
        match event {
            Event::HostKeyReceived { key, status, line } => Ok(Self::HostKey { key, status, line }),
            Event::PasswordRequest { attempt } => Ok(Self::Password { attempt }),
            Event::PromptRequest {
                name,
                instruction,
                prompts,
            } => Ok(Self::Prompts(PromptQuestion {
                name,
                instruction,
                prompts,
            })),
            event => Err(event),
        }
    }
}

impl Callbacks {
    /// Answers a question. An error comes with a last message for the server.
    pub(crate) async fn answer(
        &mut self,
        question: Question,
        connector: &mut ClientConnector,
        timer: &mut LoginTimer,
    ) -> Result<(), ConnectorError> {
        match question {
            Question::HostKey { key, status, line } => {
                let accepted = match (&mut self.host_key, &connector.config().host_key_policy) {
                    (Some(decide), HostKeyPolicy::Ask { host, port, .. }) => {
                        let question = HostKeyQuestion {
                            host: host.clone(),
                            port: *port,
                            key: *key,
                            status,
                            line,
                        };
                        timer.ask(decide(question)).await
                    }
                    _ => false,
                };
                if accepted {
                    connector.accept_host_key()
                } else {
                    Err(connector.reject_host_key())
                }
            }
            Question::Password { attempt } => {
                let password = match &mut self.password {
                    Some(ask) => timer.ask(ask(attempt)).await,
                    None => None,
                };
                connector.provide_password(password)
            }
            Question::Prompts(question) => {
                let answers = match &mut self.prompts {
                    Some(ask) => timer.ask(ask(question)).await,
                    None => None,
                };
                connector.answer_prompts(answers)
            }
        }
    }
}
