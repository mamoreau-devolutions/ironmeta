# ironmsrpc-identities

Where a Windows machine uses an account, on top of IronMSRPC: the services (`ironmsrpc-scmr`) and the scheduled tasks
(`ironmsrpc-tsch`) that run as it, and the new password for them after it changed.

```rust,ignore
let services = ServiceSource::new(scm);
let tasks = TaskSource::new(scheduler);
let sources: [&dyn IdentitySource; 2] = [&services, &tasks];

let account = Account::look_up(&lsa, r"EXAMPLE\backup").await?.ok_or("no such account")?;
let found = find_uses(&sources, &account, Some(&lsa)).await;
for used in &found.uses {
    println!("{} {} runs as {}", used.kind, used.place, used.account);
}

let report = set_password(&sources, &found.uses, &account, new_password, Mode::DryRun).await;
```

- The account can be written in any way there: `EXAMPLE\backup`, `backup@example.com`, `.\backup`, `backup` or its SID.
  `Account::look_up` asks the machine for all of them, and `find_uses` asks it about the names that are none of them.
- What the caller may not read is in `failures`, next to what was found: read it before you say that nothing else uses an
  account.
- `set_password` gives a result for each use, and goes on after a failure. With `Mode::DryRun` it sends nothing. Tasks that
  run without a stored password and managed service accounts have none to set.
- It does not change the password of the account itself. Do that first: the task scheduler checks the password, and the
  service control manager does not. What runs keeps on until it is started again.
- A password is only sent on an encrypted connection: see `ScmClient::change_config` and
  `TaskSchedulerClient::register_task_with_credentials`.

Something else that runs as accounts, such as the application pools of a web server, is another `IdentitySource`: it lists
its identities, sets the password of one, and has a `save` for changes that it keeps back.
