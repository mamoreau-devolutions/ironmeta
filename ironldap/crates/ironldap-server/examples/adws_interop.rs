//! One side of the tests of Active Directory Web Services against the C# implementation (`AdwsInteropTests`).
//!
//! `adws_interop serve` serves a directory of its own on a port of 127.0.0.1 that it prints. `adws_interop run <port>` runs
//! the commands of its input against such a server, and prints what each one gives. `adws_interop proxy <port> <policy>` serves
//! a proxy before such a server; the policy is `open`, or `part` for a part of the directory.

use std::io::{BufRead as _, Write as _};

use ironldap_connector::acceptor::NtlmUser;
use ironldap_connector::{Credentials, Policy, SspiPackage};
use ironldap_pdu::{
    AddRequest, Change, Filter, ModifyDnRequest, ModifyOperation, ModifyRequest, PartialAttribute, SearchRequest,
    SearchScope,
};
use ironldap_server::{Directory, Server, ServerConfig};
use ironldap_tokio::Error;
use ironldap_tokio::adws::{AdwsClient, AdwsConfig, AdwsError, GroupInfo, NameFormat, Object, OperationMasterRole};
use ironldap_tokio::adws_proxy::{self, AdwsProxyConfig};
use ironldap_tokio::proxy::ClientSasl;

type AnyError = Box<dyn core::error::Error>;

const BASE: &str = "DC=example,DC=com";
/// Of an account that exists only here.
const PASSWORD: &str = "P@ssw0rd";

#[tokio::main]
async fn main() -> Result<(), AnyError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["serve"] => serve().await,
        ["run", port] => run(port.parse()?).await,
        ["proxy", port, policy] => proxy(port.parse()?, policy == "part").await,
        _ => Err("usage: adws_interop serve | run <port> | proxy <port> open|part".into()),
    }
}

async fn serve() -> Result<(), AnyError> {
    let directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["top", "domainDNS"])])
        .with_naming_context(
            format!("CN=Configuration,{BASE}"),
            [("objectClass", vec!["configuration"])],
        )
        .with_entry(
            format!("CN=Admin,{BASE}"),
            [
                ("objectClass", vec!["user"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    writeln!(std::io::stdout(), "listening on {}", listener.local_addr()?)?;
    let server = Server::new(directory, ServerConfig::default());
    Ok(server.listen_adws(listener).await?)
}

/// For a server on this machine.
fn config(port: u16) -> AdwsConfig {
    let credentials = Credentials::new("EXAMPLE\\admin", PASSWORD).with_package(SspiPackage::Ntlm);
    let mut config = AdwsConfig::new("127.0.0.1", credentials);
    config.port = port;
    config
}

/// The account of its clients is the one of the server.
async fn proxy(port: u16, is_part: bool) -> Result<(), AnyError> {
    let user = NtlmUser {
        account: "admin".to_owned(),
        password: PASSWORD.to_owned(),
    };
    let mut proxy = AdwsProxyConfig::new(config(port), ClientSasl::new("PROXY", "EXAMPLE", vec![user]))?;
    if is_part {
        proxy.policy = Policy {
            subtrees: vec![format!("OU=Paris,{BASE}"), format!("CN=Configuration,{BASE}")],
            hidden_attributes: vec!["description".to_owned()],
            ..Policy::default()
        };
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    writeln!(std::io::stdout(), "listening on {}", listener.local_addr()?)?;
    loop {
        let (client, _) = listener.accept().await?;
        let proxy = proxy.clone();
        tokio::spawn(async move { adws_proxy::serve(client, &proxy, |_| Ok(None)).await });
    }
}

async fn run(port: u16) -> Result<(), AnyError> {
    let mut client = AdwsClient::new(config(port))?;
    for command in std::io::stdin().lock().lines() {
        let command = command?;
        let mut lines = match command_lines(&mut client, &command).await {
            Ok(lines) => lines,
            Err(Error::Adws(AdwsError::Fault(fault))) => {
                let code = fault.directory_error().and_then(|error| error.result_code);
                vec![format!("fault {} {}", fault.subcode, code.unwrap_or(0))]
            }
            Err(error) => return Err(error.into()),
        };
        lines.sort();
        writeln!(std::io::stdout(), "$ {command}")?;
        for line in lines {
            writeln!(std::io::stdout(), "{line}")?;
        }
    }
    Ok(())
}

/// `name=text` or `name=hex:0102`.
fn attributes(texts: &[&str]) -> Vec<PartialAttribute> {
    let mut attributes: Vec<PartialAttribute> = Vec::new();
    for text in texts {
        let (name, text) = text.split_once('=').unwrap_or((text, ""));
        let value = match text.strip_prefix("hex:") {
            Some(digits) => (0..digits.len() / 2)
                .filter_map(|i| u8::from_str_radix(digits.get(i * 2..i * 2 + 2)?, 16).ok())
                .collect(),
            None => text.as_bytes().to_vec(),
        };
        match attributes.iter_mut().find(|attribute| attribute.attr_type == name) {
            Some(attribute) => attribute.values.push(value),
            None => attributes.push(PartialAttribute::new(name, [value])),
        }
    }
    attributes
}

fn hex(value: &[u8]) -> String {
    value.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn object_lines(object: &Object) -> Vec<String> {
    let name = &object.entry.object_name;
    let mut lines = vec![format!(
        "{name} {} {} {}",
        object.class,
        object.guid.as_deref().unwrap_or("-"),
        object.rdn.as_deref().unwrap_or("-")
    )];
    for attribute in &object.entry.attributes {
        let values = attribute.values.iter();
        lines.extend(values.map(|value| format!("{name} {}={}", attribute.attr_type.to_lowercase(), hex(value))));
    }
    lines
}

fn group_lines(groups: &[GroupInfo]) -> Vec<String> {
    let line = |group: &GroupInfo| {
        let sid = hex(group.sid.as_deref().unwrap_or_default());
        format!("{} {} {:?} {:?} {sid}", group.dn, group.guid, group.scope, group.kind)
    };
    groups.iter().map(line).collect()
}

fn role(name: &str) -> OperationMasterRole {
    match name {
        "PdcEmulator" => OperationMasterRole::PdcEmulator,
        "RidMaster" => OperationMasterRole::RidMaster,
        "InfrastructureMaster" => OperationMasterRole::InfrastructureMaster,
        "SchemaMaster" => OperationMasterRole::SchemaMaster,
        _ => OperationMasterRole::DomainNamingMaster,
    }
}

async fn command_lines(client: &mut AdwsClient, command: &str) -> Result<Vec<String>, Error> {
    let or_none = |text: &Option<String>| text.clone().unwrap_or_else(|| "-".to_owned());
    Ok(match command.split('|').collect::<Vec<_>>()[..] {
        ["add", dn, ref values @ ..] => {
            let request = AddRequest {
                entry: dn.to_owned(),
                attributes: attributes(values),
            };
            vec![client.add(&request, &[]).await?]
        }
        ["replace", dn, ref values @ ..] => {
            let changes = attributes(values).into_iter();
            let request = ModifyRequest {
                object: dn.to_owned(),
                changes: changes
                    .map(|attribute| Change::new(ModifyOperation::Replace, attribute))
                    .collect(),
            };
            client.modify(&request, &[]).await?;
            Vec::new()
        }
        ["rename", dn, rdn, parent] => {
            let request = ModifyDnRequest {
                entry: dn.to_owned(),
                new_rdn: rdn.to_owned(),
                delete_old_rdn: true,
                new_superior: Some(parent.to_owned()),
            };
            client.rename(&request, &[]).await?;
            Vec::new()
        }
        ["delete", dn] => {
            client.delete(dn, &[]).await?;
            Vec::new()
        }
        ["get", dn] => object_lines(&client.get(dn, &[], &[]).await?),
        ["search", base, filter] => {
            let filter = Filter::parse(filter).map_err(|error| Error::Config(error.to_string()))?;
            let request = SearchRequest::new(base, SearchScope::WholeSubtree, filter);
            let search = client.search(&request, Some(("cn", true)), Vec::new()).await?;
            search.collect().await?.iter().flat_map(object_lines).collect()
        }
        ["members", group, recursive] => {
            let members = client.group_members(BASE, group, recursive == "true").await?;
            let line = members
                .iter()
                .map(|member| format!("{} {} {}", member.dn, member.class, or_none(&member.account_name)));
            line.collect()
        }
        ["direct", account] => group_lines(&client.direct_groups(BASE, account).await?),
        ["groups", account] => group_lines(&client.authorization_groups(BASE, account).await?),
        ["names", form, ref names @ ..] => {
            let (offered, desired) = if form == "canonical" {
                (NameFormat::DistinguishedName, NameFormat::CanonicalName)
            } else {
                (NameFormat::CanonicalName, NameFormat::DistinguishedName)
            };
            let names = names.iter().map(|name| (*name).to_owned()).collect();
            let names = client.translate_names(names, offered, desired).await?;
            let lines = names
                .iter()
                .map(|name| format!("{} {}", or_none(&name.name), name.result));
            lines.collect()
        }
        ["domain"] => {
            let domain = client.domain().await?;
            vec![
                format!("{} {} {}", domain.dn, or_none(&domain.netbios_name), domain.level),
                format!(
                    "{:?}",
                    domain.last_logon_replication_interval.map_or(0, |i| i.as_secs())
                ),
                format!("{} {}", or_none(&domain.pdc_emulator), domain.controllers.join(" ")),
                domain.linked_group_policies.join(" "),
            ]
        }
        ["forest"] => {
            let forest = client.forest().await?;
            let master = or_none(&forest.schema_master);
            vec![
                format!("{} {master}", or_none(&forest.root_domain)),
                format!("{} {}", forest.domains.join(" "), forest.sites.join(" ")),
            ]
        }
        ["controllers"] => {
            let controllers = client.domain_controllers().await?;
            let lines = controllers.iter().map(|dc| {
                format!(
                    "{} {} {:?} {} {} {}",
                    or_none(&dc.host_name),
                    or_none(&dc.site),
                    dc.roles,
                    dc.ldap_port,
                    dc.is_global_catalog,
                    dc.partitions.join(" ")
                )
            });
            lines.collect()
        }
        ["features"] => {
            let features = client.optional_features().await?;
            let lines = features.iter().map(|feature| {
                let scopes = feature.enabled_scopes.join(" ");
                format!("{} {} {} {scopes}", feature.name, feature.guid, feature.flags.bits())
            });
            lines.collect()
        }
        ["password", account, new] => {
            client.set_password(BASE, account, new).await?;
            Vec::new()
        }
        ["password", account, old, new] => {
            client.change_password(BASE, account, old, new).await?;
            Vec::new()
        }
        ["transfer", name] => {
            client.transfer_operation_master_role_for_good(role(name)).await?;
            Vec::new()
        }
        ["seize", name] => {
            let was_seized = client.seize_operation_master_role_for_good(role(name)).await?;
            vec![was_seized.to_string()]
        }
        ["enable", scope, feature] => {
            client.enable_optional_feature_for_good(scope, feature).await?;
            Vec::new()
        }
        ["disable", scope, feature] => {
            client.disable_optional_feature(scope, feature).await?;
            Vec::new()
        }
        _ => return Err(Error::Config(format!("unknown command: {command}"))),
    })
}
