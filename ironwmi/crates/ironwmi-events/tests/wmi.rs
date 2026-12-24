//! Subscriptions to WMI events of the test server, whose connections break.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use ironwmi_events::{Options, WmiItem, WmiSubscription};
use ironwmi_server::{Repository, ServerConfig, WinRmServer};
use ironwmi_tokio::wsman::{Instance, Value};
use ironwmi_tokio::{Credentials, WinRmClient};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

const NAMESPACE: &str = "root\\cimv2";
const WQL: &str = "SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'Win32_Process'";

/// Passes the connections of a port of its own to a server, until it is dropped.
struct Relay {
    address: String,
    task: JoinHandle<()>,
}

impl Relay {
    async fn new(server: &WinRmServer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = server.address();
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            while let Ok((mut near, _)) = listener.accept().await {
                connections.spawn(async move {
                    let mut far = TcpStream::connect(server).await.unwrap();
                    drop(tokio::io::copy_bidirectional(&mut near, &mut far).await);
                });
            }
        });
        Self { address, task }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn started(server: &WinRmServer, name: &str) {
    let process = Instance::new("Win32_Process", "")
        .with("Name", Value::Text(name.into()))
        .with("Handle", Value::Text("5000".into()));
    let event = Instance::new("__InstanceCreationEvent", "").with("TargetInstance", Value::Instance(process));
    server.repository().lock().unwrap().raise_event(NAMESPACE, event);
}

async fn server() -> WinRmServer {
    let mut repository = Repository::new();
    repository.set_keys(NAMESPACE, "Win32_Process", &["Handle"]);
    repository.set_keys(NAMESPACE, "__InstanceCreationEvent", &[]);
    let config = ServerConfig::with_user("alice", "s3cret!");
    WinRmServer::start(config, repository).await.unwrap()
}

fn options() -> Options {
    Options {
        wait: Duration::from_millis(200),
        first_delay: Duration::from_millis(5),
        longest_delay: Duration::from_millis(50),
        ..Options::default()
    }
}

async fn item(events: &mut WmiSubscription) -> WmiItem {
    let next = tokio::time::timeout(Duration::from_secs(60), events.next()).await;
    next.expect("no event").unwrap().unwrap()
}

fn name(item: WmiItem) -> String {
    let WmiItem::Event(event) = item else {
        panic!("{item:?}");
    };
    let process = event.object("TargetInstance").unwrap();
    process.text("Name").to_owned()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_break_is_a_loss() {
    let server = server().await;
    let relay = Arc::new(Mutex::new(Relay::new(&server).await));
    let connects = Arc::new(AtomicUsize::new(0));
    let (target, count) = (Arc::clone(&relay), Arc::clone(&connects));
    let connect = move || {
        count.fetch_add(1, Ordering::SeqCst);
        let address = target.lock().unwrap().address.clone();
        async move {
            let credentials = Credentials::new("alice".to_owned(), "s3cret!".to_owned());
            WinRmClient::connect_ntlm(&address, credentials, NAMESPACE).await
        }
    };
    let before = SystemTime::now();
    let mut events = WmiSubscription::new(connect, WQL).since(before).with_options(options());
    let WmiItem::Lost(loss) = item(&mut events).await else {
        panic!("no loss");
    };
    assert_eq!(loss.since, before);
    started(&server, "first.exe");
    assert_eq!(name(item(&mut events).await), "first.exe");

    let broken = SystemTime::now();
    let next = Relay::new(&server).await;
    *relay.lock().unwrap() = next;
    let WmiItem::Lost(loss) = item(&mut events).await else {
        panic!("no loss");
    };
    assert!(loss.since <= broken && broken <= loss.until, "{loss:?}");
    started(&server, "second.exe");
    assert_eq!(name(item(&mut events).await), "second.exe");
    assert!(connects.load(Ordering::SeqCst) >= 2);
    events.close().await;
    assert_eq!(events.next().await.unwrap(), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_password_is_tried_once() {
    let server = server().await;
    let address = server.address().to_string();
    let connects = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&connects);
    let connect = move || {
        count.fetch_add(1, Ordering::SeqCst);
        let address = address.clone();
        async move {
            let credentials = Credentials::new("alice".to_owned(), "wrong".to_owned());
            WinRmClient::connect_ntlm(&address, credentials, NAMESPACE).await
        }
    };
    let mut events = WmiSubscription::new(connect, WQL).with_options(options());
    assert_eq!(events.next().await.unwrap_err().hresult(), 0x8007_0005);
    assert_eq!(events.next().await.unwrap(), None);
    assert_eq!(connects.load(Ordering::SeqCst), 1);
}
