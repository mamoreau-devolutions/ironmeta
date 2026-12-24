# ironmsrpc-fasp

Calls of the Firewall and Advanced Security Protocol ([MS-FASP]) on top of IronMSRPC, for a console that manages the
Windows firewall of other computers: whether it is on, the settings of its profiles, its rules with all their
conditions, and the networks and other firewalls of the computer, which are read only.

The messages are sans-I/O structures that encode and decode in the transfer syntax (NDR20 or NDR64), for both sides;
with the `tokio` feature (on by default), `FirewallClient` makes the calls on an `ironmsrpc-tokio` connection. The
interface is at a TCP port that the endpoint mapper gives, and only while the computer allows it: the rules of the group
*Windows Defender Firewall Remote Management* must be enabled there. Without them, the endpoint mapper answers
`Error::EndpointNotFound`. The server wants packet privacy, the default of `BindConfig`, and an administrator.

This crate has been tested against its own server in memory and against Windows Server 2025, without group policies for its
firewall.

```rust,ignore
let port = epm::map_tcp(host, FASP).await?;
let binder = sspi_binder(BindConfig::new(vec![FASP]), &credentials, &format!("host/{host}"))?;
let firewall = FirewallClient::new(RpcClient::connect_tcp(host, port, binder).await?).await?;
for state in firewall.state().await? {
    println!("{}: on {}, in use {}", state.profile, state.enabled, state.in_use);
}
let store = firewall.open(StoreKind::DYNAMIC, Access::READ).await?;
for rule in firewall.rules(&store, &RuleFilter::readable()).await? {
    println!("{:?} {} {} {:?}", rule.name, rule.direction, rule.action, rule.protocol);
}
firewall.close(store).await?;
```

## Stores

`StoreKind::LOCAL` has what is set on the computer, `GROUP_POLICY_RESULT` what group policies set, and `DYNAMIC` what the
computer enforces, from all of them. A change goes to the local store. `profile_settings` gives what a store sets itself,
and `None` for the rest; `state` asks the dynamic store, and so tells what is in force.

## Rules

A `Rule` matches traffic that fits all its conditions, and an empty condition fits everything. A condition that got lost
would make a rule look wider than it is, so none is dropped:

- A flag, keyword or number without a name stays in its field, and `unknown()` lists them.
- `unseen()` says when the server left something out: the rule is of a later version than the structure that it was read
  in, the server itself ignores a part of it, or it replaced references by what they stand for.
- A list whose count is not the number of its elements is an error, as is a null name in a list.

`RuleFilter::default()` lists all rules as they are stored, also those that the server does not understand.
`RuleFilter::readable()` has the server replace names such as `@FirewallAPI.dll,-28502` by their texts: to show, not to
write back. With `ListFlags::INCLUDE_METADATA` the dynamic store tells why a rule is or is not enforced.

`Rule::new` gives a disabled rule. `add_rule`, `set_rule`, `set_rule_enabled` and `delete_rule` change the store, and
fail with a `RuleError`, which has the status that the server gives for the rule. `set_rule` replaces the whole rule, so
start from the one that `rule` gives. A rule is not sent when the server would keep another one: it has a condition that
the version of the server does not have, `unseen()` has a reason, or a text has a `|`, which separates the fields of a
stored rule. There is no lock: between reading a rule and writing it back, another administrator can change it.

A rule or a setting can cut the computer off, and with it the connection that made the change.

## Versions

The structure of a rule grew with Windows. `RuleFormat` has the nine that there are, from Windows Vista (2.0) to Windows
Server 2025 (2.33). `FirewallClient::new` asks the server for its version and uses the latest one that both sides have.
Later versions than 2.33 get rules of 2.33.

## Not here

- Connection security (IPsec) and main mode rules, authentication and crypto sets, and security associations. The lists of
  operations have them, for filters.
- `RRPC_FWRestoreDefaults` and `RRPC_FWDeleteAllFirewallRules`, which can cut a computer off in one call, and changes to
  the settings of the whole computer. `FirewallClient::call` takes any type with the `Method` trait.
- The queries by condition (`RRPC_FWQueryFirewallRules`): `rule` reads all rules and looks for one.
- Group policy objects. The protocol opens only the stores of the computer.

## Filtering

`FASP_READS` has the opnums that only read, `FASP_ACTIONS` those that act, for the `Policy` of `ironmsrpc-proxy`.
`FASP_IPSEC_READS` read the IPsec side. `FASP_SECRETS` read the authentication sets, whose answers have preshared keys, so
they are in a list of their own.

```rust,ignore
let read_only = Policy::new()
    .require_auth_level(AuthLevel::PKT_PRIVACY)
    .allow_operations(FASP, FASP_READS.iter().copied());
```

[MS-FASP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fasp/
