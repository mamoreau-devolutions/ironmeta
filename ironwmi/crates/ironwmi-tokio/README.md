# ironwmi-tokio

Tokio driver for IronWMI: WMI over DCOM ([MS-WMI]), through the DCOM client of `ironmsrpc-tokio`
(activation, OXID resolution, pinging) and the sans-I/O sequence of `ironwmi-connector`.

```rust,ignore
let client = WmiClient::connect("server", Credentials::new("DOMAIN\\user", "password"), "root\\cimv2").await?;
for os in client.query_instances("SELECT * FROM Win32_OperatingSystem").await? {
    println!("{:?}", os.get("Caption"));
}
client.close().await?;
```

`WmiClient::exec_query` returns a `QueryResults` to read page by page. The WS-Management transport (through
ironposh) is not implemented yet.

Live tests (`tests/live.rs`) run when `IRONWMI_TEST_SERVER`, `IRONWMI_TEST_USER` and `IRONWMI_TEST_PASSWORD`
are set.

[MS-WMI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wmi/
