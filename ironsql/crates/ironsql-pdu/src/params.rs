//! Query parameters.

use crate::rpc::{ParamValue, ProcId, RpcCall, RpcParam, RpcProc};
use crate::types::{SqlValue, TypeInfo, param_type_info};

/// A Rust value usable as a query parameter.
///
/// Implemented for every type convertible into [`SqlValue`] (integers, floats, strings, byte buffers, decimals,
/// GUIDs, date and time types, vectors, and `Option` of those). `Sync`, so that request futures are `Send`.
pub trait ToSql: Sync {
    fn to_sql(&self) -> SqlValue;

    /// The parameter's SQL type, when it is not to be inferred from the value (see [`Typed`]).
    fn sql_type(&self) -> Option<TypeInfo> {
        None
    }
}

/// A parameter of an explicit SQL type, for when the type inferred from the value is not the one wanted. Always
/// Encrypted columns need it: SQL Server takes a parameter for an encrypted column only when it is declared with
/// exactly the column's type (`nvarchar(11)`, not `nvarchar(4000)`).
#[derive(Debug, Clone, PartialEq)]
pub struct Typed {
    pub value: SqlValue,
    pub type_info: TypeInfo,
}

impl Typed {
    pub fn new(value: impl Into<SqlValue>, type_info: TypeInfo) -> Self {
        Self {
            value: value.into(),
            type_info,
        }
    }

    /// A value of a T-SQL type such as `nvarchar(11)` or `decimal(10, 2)`; `None` for a type
    /// [`TypeInfo::from_sql_type`] does not know.
    pub fn sql(value: impl Into<SqlValue>, sql_type: &str) -> Option<Self> {
        Some(Self::new(value, TypeInfo::from_sql_type(sql_type)?))
    }
}

impl ToSql for Typed {
    fn to_sql(&self) -> SqlValue {
        self.value.clone()
    }

    fn sql_type(&self) -> Option<TypeInfo> {
        Some(self.type_info.clone())
    }
}

/// The parameters of a statement: their `@P1 int, ...` declarations, and the `@P1`... RPC parameters.
pub fn statement_params(params: &[&dyn ToSql]) -> (String, Vec<RpcParam>) {
    let mut declarations = Vec::with_capacity(params.len());
    let mut values = Vec::with_capacity(params.len());
    for (i, param) in params.iter().enumerate() {
        let name = format!("@P{}", i + 1);
        let value = param.to_sql();
        match param.sql_type() {
            Some(type_info) => {
                declarations.push(format!("{name} {}", type_info.sql_type_name()));
                values.push(RpcParam::with_value(name, ParamValue::Typed { type_info, value }));
            }
            None => {
                declarations.push(format!("{name} {}", param_type_info(&value).sql_type_name()));
                values.push(RpcParam::new(name, value));
            }
        }
    }
    (declarations.join(", "), values)
}

impl<T: Clone + Into<SqlValue> + Sync> ToSql for T {
    fn to_sql(&self) -> SqlValue {
        self.clone().into()
    }
}

impl ToSql for str {
    fn to_sql(&self) -> SqlValue {
        SqlValue::String(self.to_owned())
    }
}

impl ToSql for [u8] {
    fn to_sql(&self) -> SqlValue {
        SqlValue::Binary(self.to_vec())
    }
}

/// Builds an `sp_executesql` call; parameters are named `@P1`, `@P2`, ...
pub fn sp_executesql(sql: &str, params: &[&dyn ToSql]) -> RpcCall<'static> {
    let (declarations, values) = statement_params(params);
    let mut call = RpcCall::new(RpcProc::Id(ProcId::SpExecuteSql));
    call.params.push(RpcParam::new("", sql));
    call.params.push(RpcParam::new("", declarations));
    call.params.extend(values);
    call
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn declarations() {
        let call = sp_executesql("SELECT @P1, @P2", &[&1i32, &"abc"]);
        assert_eq!(call.params.len(), 4);
        let ParamValue::Value(SqlValue::String(decl)) = &call.params[1].value else {
            panic!("declarations must be a string");
        };
        assert_eq!(decl, "@P1 int, @P2 nvarchar(4000)");
    }

    #[test]
    fn typed_parameters() {
        let ssn = Typed::sql("123-45-6789", "nvarchar(11)").unwrap();
        let call = sp_executesql("SELECT @P1, @P2", &[&ssn, &2i64]);
        let ParamValue::Value(SqlValue::String(decl)) = &call.params[1].value else {
            panic!("declarations must be a string");
        };
        assert_eq!(decl, "@P1 nvarchar(11), @P2 bigint");
        assert_eq!(call.params[2].value.type_info(), Some(ssn.type_info.clone()));
    }

    #[test]
    fn sql_types_parse() {
        for declaration in [
            "bit",
            "tinyint",
            "int",
            "bigint",
            "real",
            "float",
            "money",
            "smallmoney",
            "uniqueidentifier",
            "date",
            "time(3)",
            "datetime2(7)",
            "datetimeoffset(0)",
            "datetime",
            "smalldatetime",
            "decimal(10,2)",
            "numeric(38,0)",
            "char(10)",
            "varchar(max)",
            "nchar(5)",
            "nvarchar(4000)",
            "nvarchar(max)",
            "binary(16)",
            "varbinary(max)",
        ] {
            let info = TypeInfo::from_sql_type(declaration).unwrap();
            assert_eq!(info.sql_type_name(), declaration);
        }
        assert_eq!(
            TypeInfo::from_sql_type(" Decimal (10, 2) ").unwrap().sql_type_name(),
            "decimal(10,2)"
        );
        for invalid in [
            "nvarchar(4001)",
            "nchar(max)",
            "decimal(39,0)",
            "time(8)",
            "int(4)",
            "geography",
            "varchar(x",
        ] {
            assert_eq!(TypeInfo::from_sql_type(invalid), None, "{invalid}");
        }
    }
}
