//! LDAP pings ([MS-ADTS] 6.3.3): asking a domain controller, without a bind, what it is.
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use ironldap_core::{DecodeError, DecodeResult, EncodeResult};

use crate::{Filter, SearchRequest, SearchScope, dns};

const CTX: &str = "NetlogonResponse";
const NAMES_OFFSET: usize = 24;
const TRAILER_LEN: usize = 8;

const SUCCESS: u16 = 23;
const PAUSED: u16 = 24;
const USER_UNKNOWN: u16 = 25;

/// `NETLOGON_NT_VERSION_1`, `_5EX`, `_WITH_CLOSEST_SITE` and `_AVOID_NT4EMUL`.
const VERSION_1: u32 = 0x1;
const VERSION_5EX: u32 = 0x4;
const VERSION_CLOSEST_SITE: u32 = 0x10;
const VERSION_AVOID_NT4: u32 = 0x0100_0000;

bitflags::bitflags! {
    /// What a domain controller says it is and does (`DS_FLAG`, [MS-ADTS] 6.3.1.2).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct DomainControllerFlags: u32 {
        /// It holds the role of primary domain controller, and knows every password first.
        const PRIMARY_DOMAIN_CONTROLLER = 0x1;
        const GLOBAL_CATALOG = 0x4;
        const LDAP = 0x8;
        const DIRECTORY_SERVICE = 0x10;
        /// It runs the Kerberos KDC.
        const KEY_DISTRIBUTION_CENTER = 0x20;
        const TIME_SERVICE = 0x40;
        /// It is in the site of the client.
        const CLOSEST_SITE = 0x80;
        /// It takes changes: it is not a read-only domain controller.
        const WRITABLE = 0x100;
        const RELIABLE_TIME_SERVICE = 0x200;
        /// The naming context asked for is an application one, not a domain.
        const APPLICATION_NAMING_CONTEXT = 0x400;
        const READ_ONLY_CONTROLLER = 0x800;
        /// It takes changes, and runs Windows Server 2008 or later.
        const WRITABLE_SERVER_2008 = 0x1000;
        const WEB_SERVICES = 0x2000;
        const SERVER_2012 = 0x4000;
        const SERVER_2012_R2 = 0x8000;
        const _ = !0;
    }
}

/// The answer of a domain controller to an LDAP ping: which domain and forest it serves, under both kinds of names,
/// and in which site. Anyone can ask without a bind, so on a connection without TLS anyone on the network can also
/// forge the answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NetlogonResponse {
    /// The controller is not ready to serve: its Netlogon service is paused, or it has not replicated yet.
    pub paused: bool,
    pub flags: DomainControllerFlags,
    /// The `objectGUID` of the domain, as [`guid_string`](crate::ad::guid_string) takes it.
    pub domain_guid: [u8; 16],
    /// The DNS name of the forest, which is that of its first domain.
    pub dns_forest_name: String,
    /// The DNS name of the domain, such as `corp.example.com`.
    pub dns_domain_name: String,
    /// The full name of the domain controller.
    pub dns_host_name: String,
    /// The short name of the domain, such as `CORP`.
    pub netbios_domain_name: String,
    pub netbios_computer_name: String,
    /// The site of the domain controller.
    pub site_name: String,
    /// The site of the client by its address; empty when no subnet of the directory has it.
    pub client_site_name: String,
    /// The site closest to the client's own; `None` when the controller did not say.
    pub next_closest_site_name: Option<String>,
}

impl NetlogonResponse {
    /// The rootDSE attribute that holds it.
    pub const ATTRIBUTE: &str = "netlogon";

    /// The search that asks for it. A controller that does not serve `dns_domain` answers without the attribute;
    /// `None` for the controller's own domain, whatever it is.
    pub fn request(dns_domain: Option<&str>) -> SearchRequest {
        let version = VERSION_5EX | VERSION_CLOSEST_SITE | VERSION_AVOID_NT4;
        let domain = dns_domain.map(|domain| Filter::eq("DnsDomain", domain));
        let filters = domain.into_iter().chain([Filter::eq("NtVer", version.to_le_bytes())]);
        SearchRequest::new("", SearchScope::BaseObject, Filter::and(filters)).with_attributes([Self::ATTRIBUTE])
    }

    /// Reads the value of [`Self::ATTRIBUTE`]: a `NETLOGON_SAM_LOGON_RESPONSE_EX` ([MS-ADTS] 6.3.1.9), which is what
    /// [`Self::request`] asks for.
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    pub fn decode(value: &[u8]) -> DecodeResult<Self> {
        let error = |field, reason: &str| DecodeError::invalid_field(CTX, field, reason);
        // Pointers in the names count from the start of the structure.
        let split = value.split_last_chunk::<TRAILER_LEN>();
        let Some((body, [v0, v1, v2, v3, ..])) = split.filter(|(body, _)| body.len() >= NAMES_OFFSET) else {
            return Err(error("length", "too short"));
        };
        let version = u32::from_le_bytes([*v0, *v1, *v2, *v3]);
        let code = u16::from_le_bytes([body[0], body[1]]);
        if !matches!(code, SUCCESS | PAUSED | USER_UNKNOWN) || version & VERSION_5EX == 0 {
            let reason = format!("a response of another kind: code {code}, version {version:x}");
            return Err(DecodeError::invalid_field(CTX, "opcode", reason));
        }
        let mut position = NAMES_OFFSET;
        let mut name = || dns::read_name(body, &mut position, true).ok_or_else(|| error("names", "malformed name"));
        let mut response = Self {
            paused: code == PAUSED,
            flags: DomainControllerFlags::from_bits_retain(u32::from_le_bytes([body[4], body[5], body[6], body[7]])),
            domain_guid: [0; 16],
            dns_forest_name: name()?,
            dns_domain_name: name()?,
            dns_host_name: name()?,
            netbios_domain_name: name()?,
            netbios_computer_name: name()?,
            site_name: {
                // The name of the user, which the request does not ask about.
                name()?;
                name()?
            },
            client_site_name: name()?,
            next_closest_site_name: (version & VERSION_CLOSEST_SITE != 0).then(name).transpose()?,
        };
        response.domain_guid.copy_from_slice(&body[8..NAMES_OFFSET]);
        if position != body.len() {
            return Err(error("names", "trailing bytes"));
        }
        Ok(response)
    }

    /// Writes the value, for a server. A name that is no domain name is an error.
    pub fn encode(&self) -> EncodeResult<Vec<u8>> {
        let code = if self.paused { PAUSED } else { SUCCESS };
        let mut out = code.to_le_bytes().to_vec();
        out.extend([0, 0]);
        out.extend(self.flags.bits().to_le_bytes());
        out.extend(self.domain_guid);
        let names = [
            &self.dns_forest_name,
            &self.dns_domain_name,
            &self.dns_host_name,
            &self.netbios_domain_name,
            &self.netbios_computer_name,
            "",
            &self.site_name,
            &self.client_site_name,
        ];
        for name in names.into_iter().chain(self.next_closest_site_name.as_deref()) {
            dns::write_name(&mut out, name)?;
        }
        let closest = if self.next_closest_site_name.is_some() {
            VERSION_CLOSEST_SITE
        } else {
            0
        };
        out.extend((VERSION_1 | VERSION_5EX | closest).to_le_bytes());
        out.extend([0xFF; 4]);
        Ok(out)
    }

    /// The DNS name of a domain given by either name, which Kerberos needs: `CORP` gives `corp.example.com`. `None`
    /// when it is not this controller's domain.
    pub fn find_dns_domain(&self, domain: &str) -> Option<&str> {
        let is_ours = domain.eq_ignore_ascii_case(&self.netbios_domain_name)
            || domain.eq_ignore_ascii_case(&self.dns_domain_name);
        (is_ours && !self.dns_domain_name.is_empty()).then_some(self.dns_domain_name.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response() -> NetlogonResponse {
        NetlogonResponse {
            flags: DomainControllerFlags::WRITABLE | DomainControllerFlags::PRIMARY_DOMAIN_CONTROLLER,
            domain_guid: *b"0123456789abcdef",
            dns_forest_name: String::from("example.com"),
            dns_domain_name: String::from("corp.example.com"),
            dns_host_name: String::from("dc1.corp.example.com"),
            netbios_domain_name: String::from("CORP"),
            netbios_computer_name: String::from("DC1"),
            site_name: String::from("Default-First-Site-Name"),
            client_site_name: String::from("Montréal"),
            ..NetlogonResponse::default()
        }
    }

    /// As a domain controller writes it, with compressed names.
    #[test]
    fn compressed() {
        let mut value = vec![23, 0, 0, 0, 0xFD, 0xF3, 0x03, 0xE0];
        value.extend(b"0123456789abcdef");
        value.extend(b"\x07example\x03com\0"); // At 24.
        value.extend(b"\x04corp\xC0\x18"); // At 37.
        value.extend(b"\x03dc1\xC0\x25\x04CORP\0\x03DC1\0\0");
        let site = u8::try_from(value.len()).unwrap();
        value.extend(b"\x05Site1\0");
        value.extend([0xC0, site, 5, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
        let expected = NetlogonResponse {
            flags: DomainControllerFlags::from_bits_retain(0xE003_F3FD),
            site_name: String::from("Site1"),
            client_site_name: String::from("Site1"),
            ..response()
        };
        assert_eq!(NetlogonResponse::decode(&value).unwrap(), expected);
    }

    #[test]
    fn roundtrip() {
        let paused = NetlogonResponse {
            paused: true,
            next_closest_site_name: Some(String::from("Site.2")),
            ..response()
        };
        for response in [response(), paused, NetlogonResponse::default()] {
            assert_eq!(NetlogonResponse::decode(&response.encode().unwrap()).unwrap(), response);
        }
        assert_eq!(response().find_dns_domain("corp"), Some("corp.example.com"));
        assert_eq!(response().find_dns_domain("Corp.Example.Com"), Some("corp.example.com"));
        assert_eq!(response().find_dns_domain("OTHER"), None);
        assert_eq!(NetlogonResponse::default().find_dns_domain(""), None);
    }

    #[test]
    fn malformed() {
        let value = response().encode().unwrap();
        for len in 0..value.len() {
            assert!(NetlogonResponse::decode(&value[..len]).is_err(), "{len}");
        }
        for index in 0..value.len() {
            for byte in 0..=u8::MAX {
                let mut mutated = value.clone();
                mutated[index] = byte;
                let _ = NetlogonResponse::decode(&mutated);
            }
        }
    }

    #[test]
    fn request() {
        assert_eq!(
            NetlogonResponse::request(Some("example.com")).filter.to_string(),
            r"(&(DnsDomain=example.com)(NtVer=\14\00\00\01))"
        );
        assert_eq!(NetlogonResponse::request(None).attributes, ["netlogon"]);
    }
}
