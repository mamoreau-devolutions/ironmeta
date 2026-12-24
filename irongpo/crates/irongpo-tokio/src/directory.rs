//! What is read from the directory.

use std::net::IpAddr;

use irongpo_core::{GroupPolicyContainer, Scope, ScopeKind};
use ironldap_tokio::pdu::ad::{SdFlags, SecurityInformation};
use ironldap_tokio::pdu::{Control, Filter, ResultCode, SearchRequest, SearchResultEntry, SearchScope};

use crate::{Error, Result};

const PAGE: u32 = 500;

pub(crate) struct Directory {
    pub(crate) client: ironldap_tokio::Client,
    pub(crate) domain_dn: String,
    pub(crate) configuration_dn: Option<String>,
}

/// The values of an entry, one item for each.
pub(crate) fn values(entry: &SearchResultEntry) -> impl Iterator<Item = (&str, &[u8])> {
    entry.attributes.iter().flat_map(|attribute| {
        let values = attribute.values.iter();
        values.map(|value| (attribute.attr_type.as_str(), value.as_slice()))
    })
}

fn text<'a>(entry: &'a SearchResultEntry, attribute: &str) -> Option<&'a str> {
    std::str::from_utf8(entry.attribute(attribute)?.first_value()?).ok()
}

/// Changes only the access list.
pub(crate) fn access_list_flag() -> Result<Vec<Control>> {
    let flags = SdFlags {
        flags: SecurityInformation::DACL,
    };
    let control = Control::from_value(&flags, true).map_err(ironldap_tokio::Error::from)?;
    Ok(vec![control])
}

/// Asks for the owner, the group and the access list. Without this, the directory gives the descriptor only to those who may
/// also see what it audits.
fn security_flags() -> Result<Vec<Control>> {
    let flags = SdFlags {
        flags: SecurityInformation::OWNER | SecurityInformation::GROUP | SecurityInformation::DACL,
    };
    let control = Control::from_value(&flags, true).map_err(ironldap_tokio::Error::from)?;
    Ok(vec![control])
}

impl Directory {
    async fn search(&self, request: SearchRequest, controls: Vec<Control>) -> Result<Vec<SearchResultEntry>> {
        let entries = self.client.search_paged(request, PAGE, controls).collect().await?;
        Ok(entries)
    }

    /// The entry with this name, `None` when it is not here: a referral is to another domain.
    pub(crate) async fn entry(
        &self,
        dn: &str,
        class: Option<&str>,
        attributes: &[&str],
        with_security: bool,
    ) -> Result<Option<SearchResultEntry>> {
        let filter = Filter::present("objectClass");
        let filter = class.map_or(filter, |class| Filter::eq("objectClass", class));
        let request =
            SearchRequest::new(dn, SearchScope::BaseObject, filter).with_attributes(attributes.iter().copied());
        let controls = if with_security { security_flags()? } else { Vec::new() };
        let found = match self.client.search(request, controls).await?.collect().await {
            Ok((entries, _)) => entries,
            Err(error)
                if matches!(
                    error.result_code(),
                    Some(ResultCode::NO_SUCH_OBJECT | ResultCode::REFERRAL | ResultCode::INVALID_DN_SYNTAX)
                ) =>
            {
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        Ok(found.into_iter().next())
    }

    /// The security descriptor of an object.
    pub(crate) async fn security(&self, dn: &str) -> Result<Vec<u8>> {
        const NAME: &str = "nTSecurityDescriptor";
        let entry = self.entry(dn, None, &[NAME], true).await?;
        let descriptor = entry.and_then(|entry| Some(entry.attribute(NAME)?.first_value()?.to_vec()));
        descriptor.ok_or_else(|| Error::NotFound(format!("permissions of {dn}")))
    }

    pub(crate) fn policies_dn(&self) -> String {
        format!("CN=Policies,CN=System,{}", self.domain_dn)
    }

    pub(crate) async fn policies(&self) -> Result<Vec<SearchResultEntry>> {
        let filter = Filter::eq("objectClass", "groupPolicyContainer");
        let request = SearchRequest::new(self.policies_dn(), SearchScope::SingleLevel, filter)
            .with_attributes(GroupPolicyContainer::ATTRIBUTES);
        self.search(request, security_flags()?).await
    }

    pub(crate) async fn scope(&self, dn: &str) -> Result<Option<Scope>> {
        let attributes = ["objectClass", "gPLink", "gPOptions"];
        let entry = self.entry(dn, None, &attributes, false).await?;
        entry.as_ref().map(scope).transpose()
    }

    /// The domain, the organizational units and the sites that have links.
    pub(crate) async fn linked_scopes(&self) -> Result<Vec<Scope>> {
        let mut bases = vec![(self.domain_dn.clone(), SearchScope::WholeSubtree)];
        if let Some(configuration) = &self.configuration_dn {
            bases.push((format!("CN=Sites,{configuration}"), SearchScope::SingleLevel));
        }
        let mut scopes = Vec::new();
        for (base, depth) in bases {
            let request = SearchRequest::new(base, depth, Filter::present("gPLink")).with_attributes([
                "objectClass",
                "gPLink",
                "gPOptions",
            ]);
            for entry in self.search(request, Vec::new()).await? {
                let scope = scope(&entry)?;
                // The configuration lies below the domain that the forest began with, and some servers go on into it.
                let is_here = (scope.kind == ScopeKind::Site) == (depth == SearchScope::SingleLevel);
                // An attribute with a space is what Windows leaves of the last link.
                if is_here && !scope.links.links.is_empty() {
                    scopes.push(scope);
                }
            }
        }
        Ok(scopes)
    }

    /// The account with this distinguished name or `sAMAccountName`.
    pub(crate) async fn account_dn(&self, name: &str) -> Result<String> {
        if name.contains('=') {
            return Ok(name.to_owned());
        }
        let filter = Filter::eq("sAMAccountName", name);
        let request = SearchRequest::new(self.domain_dn.as_str(), SearchScope::WholeSubtree, filter)
            .with_attributes(["sAMAccountName"]);
        let found = self.search(request, Vec::new()).await?;
        let account = found.into_iter().next();
        account
            .map(|entry| entry.object_name)
            .ok_or_else(|| Error::NotFound(format!("account {name:?}")))
    }

    pub(crate) fn site_dn(&self, site: &str) -> Result<String> {
        if site.contains('=') {
            return Ok(site.to_owned());
        }
        let is_name = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.');
        match &self.configuration_dn {
            Some(configuration) if !site.is_empty() && site.chars().all(is_name) => {
                Ok(format!("CN={site},CN=Sites,{configuration}"))
            }
            _ => Err(Error::NotFound(format!("site {site:?}"))),
        }
    }

    /// The site of the smallest subnet that has this address.
    pub(crate) async fn site_of(&self, address: IpAddr) -> Result<Option<String>> {
        let Some(configuration) = &self.configuration_dn else {
            return Ok(None);
        };
        let base = format!("CN=Subnets,CN=Sites,{configuration}");
        let request = SearchRequest::new(base, SearchScope::SingleLevel, Filter::present("siteObject"))
            .with_attributes(["cn", "siteObject"]);
        let entries = self.search(request, Vec::new()).await?;
        let subnets = entries.iter().filter_map(|entry| {
            let length = prefix_length(text(entry, "cn")?, address)?;
            Some((length, text(entry, "siteObject")?))
        });
        Ok(subnets
            .max_by_key(|(length, _)| *length)
            .map(|(_, site)| site.to_owned()))
    }
}

/// The length of the prefix of a subnet such as `10.0.0.0/8`, when the address is in it.
fn prefix_length(subnet: &str, address: IpAddr) -> Option<u32> {
    let bits = |address| match address {
        IpAddr::V4(address) => (u128::from(address.to_bits()) << 96, 32),
        IpAddr::V6(address) => (address.to_bits(), 128),
    };
    let (network, length) = subnet.split_once('/')?;
    let network: IpAddr = network.parse().ok()?;
    let length: u32 = length.parse().ok()?;
    let ((network_bits, most), (address_bits, _)) = (bits(network), bits(address));
    let is_in = network.is_ipv4() == address.is_ipv4()
        && length <= most
        && (network_bits ^ address_bits).checked_shr(128 - length).unwrap_or(0) == 0;
    is_in.then_some(length)
}

fn scope(entry: &SearchResultEntry) -> Result<Scope> {
    let is = |class: &str| {
        entry
            .attribute("objectClass")
            .is_some_and(|classes| classes.str_values().any(|value| value.eq_ignore_ascii_case(class)))
    };
    let options = text(entry, "gPOptions").unwrap_or("0");
    Ok(Scope {
        kind: if is("site") {
            ScopeKind::Site
        } else if is("domainDNS") || is("domain") {
            ScopeKind::Domain
        } else {
            ScopeKind::OrganizationalUnit
        },
        dn: entry.object_name.clone(),
        links: text(entry, "gPLink").unwrap_or_default().parse()?,
        options: options
            .parse()
            .map_err(|_| Error::Controller(format!("gPOptions of {} is {options:?}", entry.object_name)))?,
    })
}

#[cfg(test)]
mod tests {
    use super::prefix_length;

    #[test]
    fn subnets() {
        for (subnet, address, length) in [
            ("10.0.0.0/8", "10.1.2.3", Some(8)),
            ("10.1.2.0/23", "10.1.3.255", Some(23)),
            ("10.1.2.0/23", "10.1.4.0", None),
            ("0.0.0.0/0", "10.1.4.0", Some(0)),
            ("10.0.0.0/33", "10.0.0.0", None),
            ("::/0", "10.0.0.0", None),
            ("2001:db8::/32", "2001:db8:1::1", Some(32)),
            ("2001:db8::1/128", "2001:db8::2", None),
            ("10.0.0.0", "10.0.0.0", None),
        ] {
            assert_eq!(
                prefix_length(subnet, address.parse().expect("address")),
                length,
                "{subnet} {address}"
            );
        }
    }
}
