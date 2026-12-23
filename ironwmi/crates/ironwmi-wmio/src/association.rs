//! WQL queries for the associations of an object.

use crate::path::PathParts;

/// `ASSOCIATORS OF {path}` (the objects associated with the one at `path`) or `REFERENCES OF {path}` (the
/// associations that refer to it), with the conditions that are set.
///
/// ```
/// use ironwmi_wmio::AssociationQuery;
///
/// let query = AssociationQuery::associators(r#"Win32_Service.Name="WinRM""#)
///     .association_class("Win32_DependentService")
///     .result_role("Antecedent");
/// assert_eq!(
///     query.to_wql().as_deref(),
///     Some(r#"ASSOCIATORS OF {Win32_Service.Name="WinRM"} WHERE AssocClass=Win32_DependentService ResultRole=Antecedent"#),
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssociationQuery {
    is_references: bool,
    path: String,
    association_class: Option<String>,
    result_class: Option<String>,
    role: Option<String>,
    result_role: Option<String>,
}

impl AssociationQuery {
    /// The objects associated with the one at `path`, which may name its namespace.
    pub fn associators(path: impl Into<String>) -> Self {
        Self::new(false, path.into())
    }

    /// The associations that refer to the object at `path`, which may name its namespace.
    pub fn references(path: impl Into<String>) -> Self {
        Self::new(true, path.into())
    }

    fn new(is_references: bool, path: String) -> Self {
        Self {
            is_references,
            path,
            association_class: None,
            result_class: None,
            role: None,
            result_role: None,
        }
    }

    /// Only through this association class. `REFERENCES OF` has no such condition, and leaves it out: see
    /// [`AssociationQuery::result_class`].
    #[must_use]
    pub fn association_class(mut self, class: impl Into<String>) -> Self {
        self.association_class = Some(class.into());
        self
    }

    /// Only results of this class: that of the associated objects, or for references that of the associations.
    #[must_use]
    pub fn result_class(mut self, class: impl Into<String>) -> Self {
        self.result_class = Some(class.into());
        self
    }

    /// Only the associations where the object has this role: the name of the property that refers to it.
    #[must_use]
    pub fn role(mut self, role: impl Into<String>) -> Self {
        self.role = Some(role.into());
        self
    }

    /// Only the objects that have this role in the association. `REFERENCES OF` has no such condition, and leaves it
    /// out.
    #[must_use]
    pub fn result_role(mut self, role: impl Into<String>) -> Self {
        self.result_role = Some(role.into());
        self
    }

    /// The path of the object.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The same query for the object at `path`.
    #[must_use]
    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    /// The query; `None` when a class or a role is not a name, which could otherwise change the query.
    pub fn to_wql(&self) -> Option<String> {
        let (keyword, association_class, result_role) = if self.is_references {
            ("REFERENCES", &None, &None)
        } else {
            ("ASSOCIATORS", &self.association_class, &self.result_role)
        };
        let conditions = [
            ("AssocClass", association_class),
            ("ResultClass", &self.result_class),
            ("Role", &self.role),
            ("ResultRole", result_role),
        ];
        // WMI wants a server before a namespace here.
        let has_namespace = PathParts::parse(&self.path).is_some_and(|parts| parts.namespace.is_some());
        let server = if has_namespace && !self.path.trim_start().starts_with(['\\', '/']) {
            r"\\.\"
        } else {
            ""
        };
        let mut wql = format!("{keyword} OF {{{server}{}}}", self.path);
        let mut separator = " WHERE ";
        for (name, value) in conditions {
            let Some(value) = value else { continue };
            if !is_name(value) {
                return None;
            }
            wql.push_str(&format!("{separator}{name}={value}"));
            separator = " ";
        }
        Some(wql)
    }
}

fn is_name(text: &str) -> bool {
    !text.is_empty() && text.chars().all(|c| c.is_alphanumeric() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespaces() {
        for (path, expected) in [
            ("X=@", "X=@"),
            (r#"root\a:X.K="b:c""#, r#"\\.\root\a:X.K="b:c""#),
            (r#"X.K="b:c""#, r#"X.K="b:c""#),
            (r"\\host\root:X=@", r"\\host\root:X=@"),
        ] {
            let query = AssociationQuery::references(path).to_wql();
            assert_eq!(query, Some(format!("REFERENCES OF {{{expected}}}")));
        }
    }

    #[test]
    fn conditions() {
        let all = |query: AssociationQuery| {
            query
                .association_class("A")
                .result_class("C")
                .role("R")
                .result_role("S")
                .to_wql()
        };
        assert_eq!(
            all(AssociationQuery::associators("X=@")).as_deref(),
            Some("ASSOCIATORS OF {X=@} WHERE AssocClass=A ResultClass=C Role=R ResultRole=S")
        );
        // REFERENCES OF has no AssocClass or ResultRole.
        assert_eq!(
            all(AssociationQuery::references("X=@")).as_deref(),
            Some("REFERENCES OF {X=@} WHERE ResultClass=C Role=R")
        );
        assert_eq!(
            AssociationQuery::references("X=@").to_wql().as_deref(),
            Some("REFERENCES OF {X=@}")
        );
        for name in ["", "A B", "A'", "A ResultClass=B"] {
            assert_eq!(AssociationQuery::associators("X=@").result_class(name).to_wql(), None);
        }
    }
}
