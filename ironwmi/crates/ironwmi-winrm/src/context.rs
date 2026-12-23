//! The WMI context of a call as WS-Management options.

use ironwmi_pdu::ContextValue;
use ironwmi_wsman::WsOption;

/// The options that carry the properties of a WMI context (`WbemContext::properties`; [MS-WSMV] 3.1.4.1.10): `wmi:<name>` for a property, `wmiarray:<name>` for each
/// item of an array, with their types: untyped, the values reach the provider as strings. A property that is
/// [`ContextValue::Null`] has no option.
pub fn context_options(context: &[(String, ContextValue)]) -> Vec<WsOption> {
    let mut options = Vec::new();
    for (name, value) in context {
        match value {
            ContextValue::Array(items) => options.extend(items.iter().filter_map(|i| option("wmiarray:", name, i))),
            value => options.extend(option("wmi:", name, value)),
        }
    }
    options
}

fn option(prefix: &str, name: &str, value: &ContextValue) -> Option<WsOption> {
    let (value, type_name) = match value {
        ContextValue::Bool(v) => (v.to_string(), "xs:boolean"),
        ContextValue::I1(v) => (v.to_string(), "xs:byte"),
        ContextValue::Ui1(v) => (v.to_string(), "xs:unsignedByte"),
        ContextValue::I2(v) => (v.to_string(), "xs:short"),
        ContextValue::Ui2(v) => (v.to_string(), "xs:unsignedShort"),
        ContextValue::I4(v) => (v.to_string(), "xs:int"),
        ContextValue::Ui4(v) => (v.to_string(), "xs:unsignedInt"),
        ContextValue::R4(v) => (v.to_string(), "xs:float"),
        ContextValue::R8(v) => (v.to_string(), "xs:double"),
        ContextValue::Bstr(v) => (v.clone(), "xs:string"),
        ContextValue::Null | ContextValue::Array(_) => return None,
    };
    Some(WsOption::typed(format!("{prefix}{name}"), value, type_name))
}

#[cfg(test)]
mod tests {
    use ironwmi_pdu::WbemContext;

    use super::*;

    /// The names and types that the cmdlets of Windows send for `New-NetFirewallRule -LocalPort 51433,51434`.
    #[test]
    fn names_and_types() {
        let context = WbemContext::new(ironwmi_pdu::Uuid::default())
            .with("LocalPort", vec!["51433", "51434"].into())
            .with("Protocol", "TCP".into())
            .with("Channels", vec![0_u32].into())
            .with("Mode", 2_i32.into())
            .with("Force", true.into())
            .with("Nothing", ContextValue::Null);
        let expected = [
            WsOption::typed("wmiarray:LocalPort", "51433", "xs:string"),
            WsOption::typed("wmiarray:LocalPort", "51434", "xs:string"),
            WsOption::wmi_string("Protocol", "TCP"),
            WsOption::typed("wmiarray:Channels", "0", "xs:unsignedInt"),
            WsOption::wmi_int("Mode", 2),
            WsOption::wmi_bool("Force", true),
        ];
        assert_eq!(context_options(&context.properties), expected);
        assert_eq!(expected[..2], WsOption::wmi_strings("LocalPort", ["51433", "51434"]));
    }
}
