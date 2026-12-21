//! The test server's directory, shared by the tests and the stand-in example.

use ironldap_server::Directory;

pub(crate) const BASE: &str = "DC=example,DC=com";
pub(crate) const ADMIN: &str = "CN=Admin,CN=Users,DC=example,DC=com";
pub(crate) const PASSWORD: &str = "P@ssw0rd";
/// The number of `CN=User{i}` entries.
pub(crate) const USERS: usize = 9;

/// The admin (`EXAMPLE\admin` for NTLM) and the users, under `CN=Users`.
pub(crate) fn directory() -> Directory {
    let mut directory = Directory::new()
        .with_naming_context(BASE, [("objectClass", vec!["domain"])])
        .with_entry(format!("CN=Users,{BASE}"), [("objectClass", vec!["container"])])
        .with_entry(
            ADMIN,
            [
                ("objectClass", vec!["user"]),
                ("cn", vec!["Admin"]),
                ("sAMAccountName", vec!["admin"]),
                ("userPassword", vec![PASSWORD]),
            ],
        );
    for i in 0..USERS {
        directory = directory.with_entry(
            format!("CN=User{i},CN=Users,{BASE}"),
            [
                ("objectClass", vec!["user".to_owned()]),
                ("cn", vec![format!("User{i}")]),
            ],
        );
    }
    directory
}
