//! Subscriptions on a Windows server: `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER` and `IRONWMI_TEST_PASSWORD`, with
//! `IRONWMI_TEST_EVENTS=1`, for a server that may start processes and whose firewall has the rules "Remote Event Log
//! Management". It writes some events of a source of its own to the Application log and removes the source.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::time::Duration;

use ironmsrpc_even6::{EVENT_SERVICE, EventServiceClient, event_values};
use ironmsrpc_tokio::connector::BindConfig;
use ironmsrpc_tokio::{TcpTransport, sspi_binder};
use ironwmi_events::{LogItem, LogSource, LogSubscription, Start, WmiConnection, WmiItem, WmiSubscription};
use ironwmi_tokio::wmio::CimValue;
use ironwmi_tokio::{Credentials, WinRmClient, WmiClient};

const SOURCE: &str = "ironwmi-test-events";
const NAMESPACE: &str = "root\\cimv2";
const LIMIT: Duration = Duration::from_secs(90);

#[derive(Clone)]
struct Lab {
    server: String,
    user: String,
    password: String,
}

impl Lab {
    fn new() -> Option<Self> {
        let env = |name: &str| std::env::var(name).ok().filter(|s| !s.is_empty());
        (env("IRONWMI_TEST_EVENTS")? == "1").then_some(())?;
        Some(Self {
            server: env("IRONWMI_TEST_SERVER")?,
            user: env("IRONWMI_TEST_USER")?,
            password: env("IRONWMI_TEST_PASSWORD")?,
        })
    }

    fn credentials(&self) -> Credentials {
        Credentials::new(self.user.clone(), self.password.clone())
    }

    async fn event_log(self) -> ironmsrpc_tokio::Result<EventServiceClient<TcpTransport>> {
        let config = BindConfig::new(vec![EVENT_SERVICE]);
        let binder = sspi_binder(config, &self.credentials(), &format!("host/{}", self.server))?;
        EventServiceClient::connect_tcp(&self.server, binder).await
    }

    async fn wmi(self, over_winrm: bool) -> ironwmi_tokio::Result<WmiConnection> {
        Ok(if over_winrm {
            WinRmClient::connect(&self.server, self.credentials(), NAMESPACE)
                .await?
                .into()
        } else {
            WmiClient::connect(&self.server, self.credentials(), NAMESPACE)
                .await?
                .into()
        })
    }

    async fn run(&self, command: &str) {
        let client = WmiClient::connect(&self.server, self.credentials(), NAMESPACE)
            .await
            .unwrap();
        let line = [("CommandLine", CimValue::String(command.to_owned()))];
        let output = client.invoke_row("Win32_Process", "Create", &line).await.unwrap();
        assert_eq!(output.return_value(), Some(0));
    }

    /// Writes events and removes their source.
    async fn write(&self, texts: &[&str]) {
        let events: String = texts
            .iter()
            .map(|text| format!("eventcreate /T INFORMATION /ID 1 /L APPLICATION /SO {SOURCE} /D {text} & "))
            .collect();
        let key = format!("HKLM\\SYSTEM\\CurrentControlSet\\Services\\EventLog\\Application\\{SOURCE}");
        self.run(&format!("cmd.exe /c {events}reg delete {key} /f")).await;
    }

    fn subscribe(&self, start: Start) -> LogSubscription<TcpTransport> {
        let lab = self.clone();
        let source = LogSource::channel("Application", format!("*[System[Provider[@Name='{SOURCE}']]]"));
        LogSubscription::new(move || lab.clone().event_log(), source, start)
    }
}

async fn texts(events: &mut LogSubscription<TcpTransport>, count: usize) -> Vec<String> {
    let mut texts = Vec::new();
    while texts.len() < count {
        match tokio::time::timeout(LIMIT, events.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
        {
            LogItem::Event(event) => texts.push(event_values(&event.xml).concat()),
            LogItem::Lost(loss) => panic!("{loss:?}"),
        }
    }
    texts
}

#[tokio::test(flavor = "multi_thread")]
async fn event_log() {
    let Some(lab) = Lab::new() else {
        return;
    };
    let mut events = lab.subscribe(Start::Now);
    let silence = tokio::time::timeout(Duration::from_secs(5), events.next()).await;
    assert!(silence.is_err(), "{silence:?}");
    // It is not connected now, and nothing was read yet.
    lab.write(&["one", "two", "three"]).await;
    assert_eq!(texts(&mut events, 2).await, ["one", "two"]);
    let stored = events.bookmark().unwrap().to_string();
    events.close().await;

    lab.write(&["four"]).await;
    let mut events = lab.subscribe(Start::After(stored.parse().unwrap()));
    assert_eq!(texts(&mut events, 2).await, ["three", "four"]);
    let (next, ()) = tokio::join!(texts(&mut events, 1), async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        lab.write(&["five"]).await;
    });
    assert_eq!(next, ["five"]);
    events.close().await;

    // A login that is refused, for an account that does not exist.
    let nobody = Lab {
        user: "ironwmi-nobody".to_owned(),
        ..lab
    };
    let error = nobody.subscribe(Start::Now).next().await.unwrap_err();
    assert!(!ironwmi_events::is_transient(&error), "{error}");
}

#[tokio::test(flavor = "multi_thread")]
async fn wmi() {
    let Some(lab) = Lab::new() else {
        return;
    };
    for over_winrm in [false, true] {
        let connecting = lab.clone();
        let wql = "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' \
                   AND TargetInstance.Name = 'PING.EXE'";
        let mut events = WmiSubscription::new(move || connecting.clone().wmi(over_winrm), wql);
        let (next, ()) = tokio::join!(tokio::time::timeout(LIMIT, events.next()), async {
            tokio::time::sleep(Duration::from_secs(4)).await;
            lab.run("ping.exe -n 6 127.0.0.1").await;
        });
        let Some(WmiItem::Event(event)) = next.unwrap().unwrap() else {
            panic!("no event");
        };
        assert_eq!(event.object("TargetInstance").unwrap().text("Name"), "PING.EXE");
        // The caller gives up, which is a break.
        while tokio::time::timeout(Duration::from_secs(3), events.next())
            .await
            .is_ok()
        {}
        let next = tokio::time::timeout(LIMIT, events.next()).await.unwrap().unwrap();
        assert!(matches!(next, Some(WmiItem::Lost(_))), "{next:?}");
        events.close().await;
    }
}
