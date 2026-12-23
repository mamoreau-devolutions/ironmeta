//! What is asked of the server, whatever the transport.

use core::fmt;

use ironwmi_tokio::wmio::{CimValue, ObjectPath};

/// A method to call on an instance.
#[derive(Clone, PartialEq)]
pub(crate) struct Call {
    pub(crate) class: &'static str,
    /// All the keys of the instance: WinRM finds it by them.
    pub(crate) keys: Vec<(&'static str, CimValue)>,
    pub(crate) method: &'static str,
    pub(crate) arguments: Vec<(&'static str, CimValue)>,
}

impl Call {
    pub(crate) fn new<const N: usize>(
        class: &'static str,
        keys: [(&'static str, CimValue); N],
        method: &'static str,
    ) -> Self {
        Self {
            class,
            keys: keys.into(),
            method,
            arguments: Vec::new(),
        }
    }

    #[must_use]
    pub(crate) fn with(mut self, name: &'static str, value: CimValue) -> Self {
        self.arguments.push((name, value));
        self
    }

    /// `SqlService.StartService`.
    pub(crate) fn name(&self) -> String {
        format!("{}.{}", self.class, self.method)
    }

    /// The path of the instance, for DCOM.
    pub(crate) fn path(&self) -> Option<String> {
        self.keys
            .iter()
            .fold(ObjectPath::new(self.class), |path, (name, value)| {
                path.key(*name, value.clone())
            })
            .to_path()
    }

    /// The selectors of the instance, for WinRM.
    pub(crate) fn selectors(&self) -> Vec<(&'static str, String)> {
        self.keys
            .iter()
            .map(|(name, value)| {
                let text = match value {
                    CimValue::String(text) => text.clone(),
                    CimValue::Boolean(value) => value.to_string(),
                    value => value.as_i64().map(|n| n.to_string()).unwrap_or_default(),
                };
                (*name, text)
            })
            .collect()
    }
}

/// Without the values of the arguments, which may be passwords.
impl fmt::Debug for Call {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let arguments: Vec<_> = self.arguments.iter().map(|(name, _)| name).collect();
        f.debug_struct("Call")
            .field("class", &self.class)
            .field("keys", &self.keys)
            .field("method", &self.method)
            .field("arguments", &arguments)
            .finish()
    }
}

pub(crate) fn text(value: &str) -> CimValue {
    CimValue::String(value.to_owned())
}

/// The instances of `class` whose properties are the texts of `conditions`.
pub(crate) fn select(class: &str, conditions: &[(&str, &str)]) -> String {
    let mut wql = format!("SELECT * FROM {class}");
    for (i, (name, value)) in conditions.iter().enumerate() {
        wql.push_str(if i == 0 { " WHERE " } else { " AND " });
        wql.push_str(name);
        wql.push_str(" = '");
        for c in value.chars() {
            if matches!(c, '\\' | '\'') {
                wql.push('\\');
            }
            wql.push(c);
        }
        wql.push('\'');
    }
    wql
}

/// The versions of SQL Server that the names of the namespaces have, the newest first. `ComputerManagement` alone is that of
/// SQL Server 2005, version 9.
pub(crate) fn versions<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<(u32, String)> {
    const PREFIX: &str = "ComputerManagement";

    let mut versions: Vec<_> = names
        .into_iter()
        .filter_map(|name| {
            let prefix = name.get(..PREFIX.len())?;
            let digits = name.get(PREFIX.len()..)?;
            let version = if digits.is_empty() { 9 } else { digits.parse().ok()? };
            prefix.eq_ignore_ascii_case(PREFIX).then(|| (version, name.to_owned()))
        })
        .collect();
    versions.sort_by_key(|(version, _)| core::cmp::Reverse(*version));
    versions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries_escape_their_values() {
        assert_eq!(select("SqlService", &[]), "SELECT * FROM SqlService");
        assert_eq!(
            select("X", &[("A", r"it's a\b"), ("B", "")]),
            r"SELECT * FROM X WHERE A = 'it\'s a\\b' AND B = ''"
        );
    }

    #[test]
    fn versions_are_numbers() {
        let names = [
            "ServerEvents",
            "ComputerManagement9x",
            "ComputerManagement",
            "ComputerManagement10",
            "computermanagement16",
            "ComputerManagement8",
        ];
        let found: Vec<_> = versions(names).into_iter().map(|(version, _)| version).collect();
        assert_eq!(found, [16, 10, 9, 8]);
    }

    #[test]
    fn calls_name_their_instance() {
        let call = Call::new(
            "HADRServiceSettings",
            [
                ("InstanceName", text(r#"a"b\c"#)),
                ("CanSet", CimValue::Boolean(true)),
                ("Number", CimValue::Uint32(7)),
            ],
            "Set",
        )
        .with("Password", text("hunter2"));
        assert_eq!(
            call.path().as_deref(),
            Some(r#"HADRServiceSettings.InstanceName="a\"b\\c",CanSet=TRUE,Number=7"#)
        );
        assert_eq!(
            call.selectors(),
            [
                ("InstanceName", r#"a"b\c"#.to_owned()),
                ("CanSet", "true".to_owned()),
                ("Number", "7".to_owned())
            ]
        );
        assert!(!format!("{call:?}").contains("hunter2"));
    }
}
