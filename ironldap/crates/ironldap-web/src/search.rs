//! Search options: the controls of a search, from JavaScript.

use ironldap_pdu::ad::{
    Asq, DomainScope, ExtendedDn, ExtendedDnFormat, SdFlags, SearchOptions as AdSearchOptions, SearchOptionsFlags,
    SecurityInformation, ShowDeactivatedLink, ShowDeleted, ShowRecycled,
};
use ironldap_pdu::controls::{SortKey, SortRequest, VlvRequest, VlvTarget};
use ironldap_pdu::{Control, ControlValue, EncodeResult, SearchRequest};
use wasm_bindgen::prelude::*;

/// A virtual list view: a window of a sorted result.
#[derive(Debug, Clone)]
pub(crate) struct Vlv {
    pub(crate) before: u32,
    pub(crate) after: u32,
    pub(crate) target: VlvTarget,
}

/// The options of [`LdapSession::searchWith`](crate::LdapSession): limits, paging, server-side sorting, virtual
/// list views and Active Directory's search controls.
#[wasm_bindgen]
#[derive(Debug, Clone, Default)]
pub struct SearchOptions {
    pub(crate) page_size: Option<u32>,
    size_limit: u32,
    time_limit: u32,
    types_only: bool,
    sort: Vec<SortKey>,
    pub(crate) vlv: Option<Vlv>,
    extended_dn: Option<ExtendedDnFormat>,
    sd_flags: Option<u32>,
    show_deleted: bool,
    show_recycled: bool,
    show_deactivated_links: bool,
    domain_scope: bool,
    phantom_root: bool,
    asq: Option<String>,
}

#[wasm_bindgen]
impl SearchOptions {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads every page of a paged search of `size` entries per page.
    #[wasm_bindgen(js_name = pageSize)]
    pub fn page_size(mut self, size: u32) -> Self {
        self.page_size = Some(size);
        self
    }

    /// The most entries the server returns (0: no limit asked).
    #[wasm_bindgen(js_name = sizeLimit)]
    pub fn size_limit(mut self, limit: u32) -> Self {
        self.size_limit = limit;
        self
    }

    /// The most seconds the server spends (0: no limit asked).
    #[wasm_bindgen(js_name = timeLimit)]
    pub fn time_limit(mut self, seconds: u32) -> Self {
        self.time_limit = seconds;
        self
    }

    /// Attribute names without values.
    #[wasm_bindgen(js_name = typesOnly)]
    pub fn types_only(mut self, types_only: bool) -> Self {
        self.types_only = types_only;
        self
    }

    /// Sorts on the server (RFC 2891) by `attribute`, in reverse with a leading `-` (`-whenCreated`); an ordering
    /// rule after a colon (`cn:1.2.840.113556.1.4.1499`). Active Directory sorts on one key.
    pub fn sort(mut self, key: String) -> Self {
        let (reverse, key) = match key.strip_prefix('-') {
            Some(key) => (true, key),
            None => (false, key.as_str()),
        };
        let (attribute, rule) = match key.split_once(':') {
            Some((attribute, rule)) => (attribute, Some(rule.to_owned())),
            None => (key, None),
        };
        self.sort.push(SortKey {
            attribute_type: attribute.to_owned(),
            ordering_rule: rule,
            reverse_order: reverse,
        });
        self
    }

    /// A virtual list view of the sorted result: `before` and `after` entries around the 1-based `offset` of a list
    /// of about `contentCount` entries (0 when unknown). Needs [`sort`](Self::sort).
    pub fn vlv(mut self, before: u32, after: u32, offset: u32, content_count: u32) -> Self {
        self.vlv = Some(Vlv {
            before,
            after,
            target: VlvTarget::ByOffset { offset, content_count },
        });
        self
    }

    /// A virtual list view around the first entry whose sort key is at least `value`.
    #[wasm_bindgen(js_name = vlvValue)]
    pub fn vlv_value(mut self, before: u32, after: u32, value: String) -> Self {
        self.vlv = Some(Vlv {
            before,
            after,
            target: VlvTarget::GreaterThanOrEqual(value.into_bytes()),
        });
        self
    }

    /// DNs as `<GUID=…>;<SID=…>;dn` (`LDAP_SERVER_EXTENDED_DN_OID`): GUID and SID as strings, or as hexadecimal
    /// with `hex`.
    #[wasm_bindgen(js_name = extendedDn)]
    pub fn extended_dn(mut self, hex: bool) -> Self {
        self.extended_dn = Some(if hex {
            ExtendedDnFormat::Hex
        } else {
            ExtendedDnFormat::String
        });
        self
    }

    /// The parts of `nTSecurityDescriptor` to read (`LDAP_SERVER_SD_FLAGS_OID`): owner 1, group 2, DACL 4,
    /// SACL 8.
    #[wasm_bindgen(js_name = sdFlags)]
    pub fn sd_flags(mut self, flags: u32) -> Self {
        self.sd_flags = Some(flags);
        self
    }

    /// Tombstones and deleted objects too (`LDAP_SERVER_SHOW_DELETED_OID`).
    #[wasm_bindgen(js_name = showDeleted)]
    pub fn show_deleted(mut self, show: bool) -> Self {
        self.show_deleted = show;
        self
    }

    /// Recycled objects too (`LDAP_SERVER_SHOW_RECYCLED_OID`).
    #[wasm_bindgen(js_name = showRecycled)]
    pub fn show_recycled(mut self, show: bool) -> Self {
        self.show_recycled = show;
        self
    }

    /// Link values that name deleted objects (`LDAP_SERVER_SHOW_DEACTIVATED_LINK_OID`).
    #[wasm_bindgen(js_name = showDeactivatedLinks)]
    pub fn show_deactivated_links(mut self, show: bool) -> Self {
        self.show_deactivated_links = show;
        self
    }

    /// No continuation references (`LDAP_SERVER_DOMAIN_SCOPE_OID`).
    #[wasm_bindgen(js_name = domainScope)]
    pub fn domain_scope(mut self, domain_scope: bool) -> Self {
        self.domain_scope = domain_scope;
        self
    }

    /// Every naming context under the base, on a global catalog (the phantom root flag of
    /// `LDAP_SERVER_SEARCH_OPTIONS_OID`).
    #[wasm_bindgen(js_name = phantomRoot)]
    pub fn phantom_root(mut self, phantom_root: bool) -> Self {
        self.phantom_root = phantom_root;
        self
    }

    /// An attribute scoped query (`LDAP_SERVER_ASQ_OID`): searches the entries the base's DN-valued `attribute`
    /// names (such as a group's `member`); the scope must be `base`.
    pub fn asq(mut self, attribute: String) -> Self {
        self.asq = Some(attribute);
        self
    }
}

impl SearchOptions {
    /// Applies the limits to `request`.
    pub(crate) fn apply(&self, request: SearchRequest) -> SearchRequest {
        SearchRequest {
            size_limit: self.size_limit,
            time_limit: self.time_limit,
            types_only: self.types_only,
            ..request
        }
    }

    /// The controls, except paging.
    pub(crate) fn controls(&self) -> EncodeResult<Vec<Control>> {
        fn critical<T: ControlValue>(value: &T) -> EncodeResult<Control> {
            Control::from_value(value, true)
        }
        let mut controls = Vec::new();
        if !self.sort.is_empty() {
            controls.push(critical(&SortRequest {
                keys: self.sort.clone(),
            })?);
        }
        if let Some(vlv) = &self.vlv {
            controls.push(critical(&VlvRequest {
                before_count: vlv.before,
                after_count: vlv.after,
                target: vlv.target.clone(),
                context_id: None,
            })?);
        }
        if let Some(format) = self.extended_dn {
            controls.push(critical(&ExtendedDn { format: Some(format) })?);
        }
        if let Some(flags) = self.sd_flags {
            controls.push(critical(&SdFlags {
                flags: SecurityInformation::from_bits_retain(flags),
            })?);
        }
        if self.show_deleted {
            controls.push(critical(&ShowDeleted)?);
        }
        if self.show_recycled {
            controls.push(critical(&ShowRecycled)?);
        }
        if self.show_deactivated_links {
            controls.push(critical(&ShowDeactivatedLink)?);
        }
        if self.domain_scope {
            controls.push(critical(&DomainScope)?);
        }
        if self.phantom_root {
            controls.push(critical(&AdSearchOptions {
                flags: SearchOptionsFlags::PHANTOM_ROOT,
            })?);
        }
        if let Some(attribute) = &self.asq {
            controls.push(critical(&Asq {
                source_attribute: attribute.clone(),
            })?);
        }
        Ok(controls)
    }
}
