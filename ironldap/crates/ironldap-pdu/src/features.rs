//! The optional features of Active Directory, such as the recycle bin ([MS-ADTS] 3.1.1.9).
//!
//! [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/

use bitflags::bitflags;

use crate::ad::guid_string;
use crate::{Filter, SearchRequest, SearchResultEntry, SearchScope};

bitflags! {
    /// `msDS-OptionalFeatureFlags` ([MS-ADTS] 2.2.17).
    ///
    /// [MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
    pub struct OptionalFeatureFlags: i32 {
        /// It is enabled for a forest: the scope is the `CN=Partitions` container.
        const FOREST = 0x1;
        /// It is enabled for a domain.
        const DOMAIN = 0x2;
        /// It can be disabled again. Most cannot.
        const DISABLABLE = 0x4;
        /// It is enabled for one domain controller.
        const SERVER = 0x8;
        const _ = !0;
    }
}

/// An optional feature, and where it is enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalFeature {
    pub dn: String,
    pub name: String,
    /// The GUID that names it in the request to enable it, as text.
    pub guid: String,
    pub flags: OptionalFeatureFlags,
    /// The DNs of what it is enabled for; none when it is not enabled.
    pub enabled_scopes: Vec<String>,
    /// The functional level that the forest has to have.
    pub required_forest_level: Option<i32>,
    /// The functional level that the domain has to have.
    pub required_domain_level: Option<i32>,
}

impl OptionalFeature {
    /// The recycle bin, which keeps the attributes of deleted objects.
    pub const RECYCLE_BIN: &'static str = "766ddcd8-acd0-445e-f3b9-a7f9b6744f2a";

    /// The search for all of them, in the `configurationNamingContext` of the rootDSE.
    pub fn request(configuration_naming_context: &str) -> SearchRequest {
        SearchRequest::new(
            format!(
                "CN=Optional Features,CN=Directory Service,CN=Windows NT,CN=Services,{configuration_naming_context}"
            ),
            SearchScope::SingleLevel,
            Filter::eq("objectClass", "msDS-OptionalFeature"),
        )
        .with_attributes([
            "cn",
            "msDS-OptionalFeatureGUID",
            "msDS-OptionalFeatureFlags",
            "msDS-EnabledFeatureBL",
            "msDS-RequiredForestBehaviorVersion",
            "msDS-RequiredDomainBehaviorVersion",
        ])
    }

    /// Reads an entry of that search; `None` for one that lacks a name or the GUID.
    pub fn from_entry(entry: &SearchResultEntry) -> Option<Self> {
        let values = |name| entry.attribute(name).map_or(&[][..], |attribute| &attribute.values);
        let text = |name| {
            let value = values(name).first()?;
            String::from_utf8(value.clone()).ok()
        };
        let number = |name| text(name)?.parse().ok();
        Some(Self {
            dn: entry.object_name.clone(),
            name: text("cn")?,
            guid: guid_string(values("msDS-OptionalFeatureGUID").first()?)?,
            flags: OptionalFeatureFlags::from_bits_retain(number("msDS-OptionalFeatureFlags").unwrap_or(0)),
            enabled_scopes: values("msDS-EnabledFeatureBL")
                .iter()
                .map(|value| String::from_utf8_lossy(value).into_owned())
                .collect(),
            required_forest_level: number("msDS-RequiredForestBehaviorVersion"),
            required_domain_level: number("msDS-RequiredDomainBehaviorVersion"),
        })
    }
}
