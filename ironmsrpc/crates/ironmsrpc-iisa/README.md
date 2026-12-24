# ironmsrpc-iisa

IIS administration over DCOM, the IIS Application Host COM Protocol ([MC-IISA]), on top of IronMSRPC: the
configuration of a web server since IIS 7, `applicationHost.config`, and its application pools and sites.

`IisAdmin` lists the application pools, the sites and the virtual directories, finds every account that they use, sets
an account or only its password, and starts, stops and recycles a pool:

```rust,ignore
let dcom = DcomClient::new("web01.example.com", credentials);
let iis = IisAdmin::connect(&dcom).await?;
let mut pools = Vec::new();
for used in iis.identities().await? {
    if used.user_name.eq_ignore_ascii_case(r"EXAMPLE\svc-web") {
        iis.set_password(&used.place, &password).await?;
        if let IdentityPlace::ApplicationPool(name) = used.place {
            pools.push(name);
        }
    }
}
iis.commit().await?;
for pool in pools {
    iis.recycle_pool(&pool).await?;
}
```

Changes wait at the server until `commit`, and are lost when it is not called; `start_pool`, `stop_pool` and
`recycle_pool` act at once. When a change fails, some of it may wait already: drop the `IisAdmin` instead of committing.

Any section can be read and changed with the types of the interfaces: `section` gives an `Element`, with its properties,
child elements, collection and methods.

```rust,ignore
let documents = iis.section("system.webServer/defaultDocument", "MACHINE/WEBROOT/APPHOST").await?;
documents.property("enabled").await?.set_value(&true.into()).await?;
let files = documents.element("files").await?.collection().await?.expect("a collection");
let file = files.create("add").await?;
file.property("value").await?.set_value(&"index.htm".into()).await?;
files.add(&file, Some(0)).await?;
iis.commit().await?;
```

The account must be an administrator of the server, whose firewall must let in port 135 and the port of the object
exporter (`dllhost.exe`). Passwords: a server gives them in clear to its administrators, so `Property::value` of one
does too, and no `Debug` form or error of this crate shows the text of a value. `DcomClient` encrypts its connections by
default; keep it so.

Feature `server` has the same interfaces over a configuration in memory, for tests: `IisStore`.

Not here: the schema, the interfaces that define sections and locations (`IAppHostConfigManager` and those under it),
and those that a client implements (path mapper, change handler).

[MC-IISA]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/mc-iisa/
