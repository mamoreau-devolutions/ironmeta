# ironwmi

Meta crate of [IronWMI](https://github.com/mamoreau-devolutions/ironmeta/tree/master/ironwmi): re-exports
`ironwmi-tokio`, the WMI client over DCOM, and through it the lower crates (`connector`, `pdu`, `wmio`).

Features: `winrm` adds `WinRmClient` (WS-Management over HTTP with WinRM message encryption), and `winrm-tls`
adds HTTPS through rustls, and `winrm-credssp` adds CredSSP authentication.
