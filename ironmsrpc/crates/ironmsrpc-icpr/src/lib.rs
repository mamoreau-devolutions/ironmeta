#![doc = include_str!("../README.md")]

#[cfg(feature = "tokio")]
mod client;
mod constants;
mod der;
mod directory;
mod outcome;
mod properties;
mod request;
#[cfg(feature = "server")]
pub mod server;
mod stubs;
mod summary;

#[cfg(all(test, feature = "server", feature = "tokio"))]
mod tests;

#[cfg(feature = "tokio")]
pub use client::{CertPassageClient, CertRequestClient};
pub use constants::*;
pub use directory::{
    CA_ATTRIBUTES, CA_FILTER, CertificateTemplate, EnrollmentAce, EnrollmentPermissions, EnterpriseCa,
    TEMPLATE_ATTRIBUTES, TEMPLATE_FILTER, enrollment_services_dn, templates_dn,
};
pub use outcome::{AnswerError, IssuedCertificate, Outcome};
/// The keys, names and signatures of a [`RequestBuilder`].
pub use picky;
pub use properties::{CaInfo, CaType, PropertyInfo, PropertyType, read_number, read_templates};
pub use request::{CertificateRequest, RequestBuilder, RequestError};
pub use stubs::*;
pub use summary::{RequestFormat, RequestSummary};
