# ironwmi-events

Subscriptions to the events of a Windows server for programs that run for months: when the connection breaks, or the server
restarts, they connect again by themselves and go on.

- `LogSubscription`: the event logs, by [MS-EVEN6] over TCP. After a break it goes on after the last event that the caller got.
- `WmiSubscription`: a WQL event query, over DCOM or WinRM. WMI keeps nothing for a client that is away, so it says for how
  long there was no subscription.

```rust,ignore
use ironwmi_events::{LogItem, LogSource, LogSubscription, Start};

let source = LogSource::channel("System", "*[System[Level=2]]");
let start = match load_position() {
    Some(text) => Start::After(text.parse()?),
    None => Start::Now,
};
let mut events = LogSubscription::new(connect, source, start);
while let Some(item) = events.next().await? {
    match item {
        LogItem::Event(event) => {
            handle(&event);
            store_position(&event.bookmark.to_string());
        }
        LogItem::Lost(loss) => tracing::warn!(?loss, "events are missing"),
    }
}
```

`connect` is a function that makes an `EventServiceClient`, such as with `EventServiceClient::connect_tcp`. The firewall of the
server needs its rules "Remote Event Log Management".

## What it promises

- **Nothing twice, and no silent loss.** While the program runs, each event comes once. Across a restart of the program it
  depends on when the bookmark is stored: after the work, an event comes again if the program stops between the two; before it,
  the event is missed.
- **What the server no longer has is said.** `LogItem::Lost` tells the records that the log deleted, or that it was cleared or
  made again. The bookmark has the time of its event, so a log that starts its numbers again is noticed.
  While it is connected, a subscription notices deleted records by a jump in the numbers, for the query `*` of one channel only:
  with another query, the events that it does not select leave jumps too. A caller of such a query has to read faster than the
  log fills up.
- **A slow caller costs no memory.** A batch (100 events) is read when the caller asks for the first one of it. The rest stays
  in the log of the server.
- **No account is locked.** Only what can pass is tried again: a server or a domain controller that is not reachable, is
  starting, or closed the connection (`is_transient`). A refused login ends the subscription at the first time, as do a wrong
  query and a channel that is not there.
- **The server is not overrun.** The wait before an attempt goes from a second to five minutes, with a random part. It starts
  again at a second after an event, or a minute of connection.

Dropping the future of `next` loses no event of a log, but costs a new connection: keep it rather than call `next` with a short
timeout again and again. `with_observer` tells when the subscription is connected and when it waits, and why.

When the query selects few events, the others can push the last one out of the log. So after five minutes without an event, the
position moves to the end of the log; `LogSubscription::bookmark` has it.

## Tests

`tests/log.rs` and `tests/wmi.rs` run against test servers of this repository. `tests/live.rs` needs a Windows server and says
which variables.
