//! The calls for DHCPv6, on Windows Server 2008 and later.

use std::net::Ipv6Addr;

use ironmsrpc_ndr::{NdrEnum, WideString};
use ironmsrpc_tokio::{Error, Result, Transport};

use crate::client::{DhcpClient, PAGE_BYTES, PAGE_ELEMENTS, elements, missing, pointers, vendor_flags};
use crate::lease::Lease6;
use crate::message::{
    AddSubnetElement6, CreateSubnet6, DeleteClient6, DeleteSubnet6, EnumClients6, EnumOptionValues6, EnumOptions6,
    EnumSubnetElements6, EnumSubnets6, GetClient6, GetConfig6, GetStatistics6, GetSubnetInfo6, Method,
    RemoveOptionValue6, RemoveSubnetElement6, SetOptionValue6, SetSubnetInfo6,
};
use crate::option::{OptionDefinition, OptionLevel6, OptionSetting, option_data};
use crate::pages::Pages;
use crate::scope::{AddressRange, NewScope6, Reservation6, Scope6, ServerStatistics6};
use crate::structures::{error, force};
use crate::structures6::{Address6, ServerConfig6, SubnetElement6, element_type6};

impl<T: Transport> DhcpClient<T> {
    /// The settings of the server for all scopes, or of one scope.
    pub async fn settings6(&self, level: OptionLevel6) -> Result<ServerConfig6> {
        self.get(&GetConfig6 { scope: level.into() }).await
    }

    pub async fn statistics6(&self) -> Result<ServerStatistics6> {
        Ok(self.get(&GetStatistics6 {}).await?.into())
    }

    /// The prefixes of the scopes.
    pub fn scope_prefixes(&self) -> Pages<'_, T, EnumSubnets6, Ipv6Addr> {
        let request = EnumSubnets6 {
            resume_handle: 0,
            preferred_maximum: PAGE_ELEMENTS,
        };
        Pages::new(self, request, |page| elements(page, |prefix| Ok(prefix.0)))
    }

    /// All the IPv6 scopes, with one call for each.
    pub async fn scopes6(&self) -> Result<Vec<Scope6>> {
        let mut scopes = Vec::new();
        for prefix in self.scope_prefixes().collect().await? {
            match self.scope6(prefix).await {
                Ok(scope) => scopes.push(scope),
                // Deleted since.
                Err(Error::Status { status, .. }) if status == error::SUBNET_NOT_PRESENT => {}
                Err(error) => return Err(error),
            }
        }
        Ok(scopes)
    }

    pub async fn scope6(&self, prefix: Ipv6Addr) -> Result<Scope6> {
        Ok(self.get(&GetSubnetInfo6 { prefix: prefix.into() }).await?.into())
    }

    pub async fn create_scope6(&self, scope: &NewScope6) -> Result<()> {
        let request = CreateSubnet6 {
            prefix: scope.0.prefix.into(),
            info: (&scope.0).into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Changes the name, the comment, the preference and the state of a scope.
    pub async fn update_scope6(&self, scope: &Scope6) -> Result<()> {
        let request = SetSubnetInfo6 {
            prefix: scope.prefix.into(),
            info: scope.into(),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Whether the server gives addresses of a scope.
    pub async fn set_scope6_active(&self, prefix: Ipv6Addr, active: bool) -> Result<()> {
        let mut scope = self.scope6(prefix).await?;
        scope.is_active = active;
        self.update_scope6(&scope).await
    }

    /// Deletes a scope. Without `with_leases` the server refuses when it has leases.
    pub async fn delete_scope6(&self, prefix: Ipv6Addr, with_leases: bool) -> Result<()> {
        let request = DeleteSubnet6 {
            prefix: prefix.into(),
            force: NdrEnum(if with_leases { force::FULL } else { force::NONE }),
        };
        self.call(&request).await?;
        Ok(())
    }

    async fn add_element6(&self, prefix: Ipv6Addr, element: SubnetElement6) -> Result<()> {
        let request = AddSubnetElement6 {
            prefix: prefix.into(),
            element,
        };
        self.call(&request).await?;
        Ok(())
    }

    async fn remove_element6(&self, prefix: Ipv6Addr, element: SubnetElement6, force: u16) -> Result<()> {
        let request = RemoveSubnetElement6 {
            prefix: prefix.into(),
            element,
            force: NdrEnum(force),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// The addresses of the prefix that the scope does not give.
    pub async fn exclusions6(&self, prefix: Ipv6Addr) -> Result<Vec<AddressRange<Ipv6Addr>>> {
        let request = enum_elements(prefix, element_type6::EXCLUDED_IP_RANGES);
        Pages::new(self, request, |page| {
            elements(page, |element| Ok(element.as_exclusion()?))
        })
        .collect()
        .await
    }

    pub async fn add_exclusion6(&self, prefix: Ipv6Addr, range: AddressRange<Ipv6Addr>) -> Result<()> {
        self.add_element6(prefix, SubnetElement6::exclusion(range)).await
    }

    pub async fn remove_exclusion6(&self, prefix: Ipv6Addr, range: AddressRange<Ipv6Addr>) -> Result<()> {
        self.remove_element6(prefix, SubnetElement6::exclusion(range), force::NONE)
            .await
    }

    pub fn reservations6(&self, prefix: Ipv6Addr) -> Pages<'_, T, EnumSubnetElements6, Reservation6> {
        let request = enum_elements(prefix, element_type6::RESERVED_IPS);
        Pages::new(self, request, |page| {
            elements(page, |element| Ok(Reservation6::from_element(element)?))
        })
    }

    pub async fn add_reservation6(&self, prefix: Ipv6Addr, reservation: &Reservation6) -> Result<()> {
        self.add_element6(prefix, reservation.element()).await
    }

    /// Deletes a reservation and the lease of its client.
    pub async fn remove_reservation6(&self, prefix: Ipv6Addr, reservation: &Reservation6) -> Result<()> {
        self.remove_element6(prefix, reservation.element(), force::FULL).await
    }

    /// The leases of a scope.
    pub fn leases6(&self, prefix: Ipv6Addr) -> Pages<'_, T, EnumClients6, Lease6> {
        let request = EnumClients6 {
            prefix: prefix.into(),
            resume_handle: Address6::default(),
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| pointers(EnumClients6::NAME, page))
    }

    /// The lease at an address, `None` when there is none.
    pub async fn lease6(&self, address: Ipv6Addr) -> Result<Option<Lease6>> {
        let response = self.send(&GetClient6 { search: address.into() }).await?;
        match response.status {
            error::SUCCESS => {
                let client = response.value.ok_or_else(|| missing(GetClient6::NAME))?;
                Ok(Some(client.into()))
            }
            error::JET_ERROR => Ok(None),
            status => Err(Error::Status {
                operation: GetClient6::NAME,
                status,
            }),
        }
    }

    /// Deletes the lease at an address. The server refuses for a reservation.
    pub async fn delete_lease6(&self, address: Ipv6Addr) -> Result<()> {
        self.call(&DeleteClient6 { search: address.into() }).await?;
        Ok(())
    }

    /// The definitions of the standard options, or those of a vendor class.
    pub fn option_definitions6(&self, vendor_class: Option<&str>) -> Pages<'_, T, EnumOptions6, OptionDefinition> {
        let request = EnumOptions6 {
            flags: vendor_flags(vendor_class),
            class_name: None,
            vendor_name: vendor_class.map(WideString::from),
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| elements(page, |info| Ok(info.try_into()?)))
    }

    /// The standard options that have a value at a level.
    pub fn options6(&self, level: OptionLevel6) -> Pages<'_, T, EnumOptionValues6, OptionSetting> {
        let request = EnumOptionValues6 {
            flags: 0,
            class_name: None,
            vendor_name: None,
            scope: level.into(),
            resume_handle: 0,
            preferred_maximum: PAGE_BYTES,
        };
        Pages::new(self, request, |page| elements(page, |value| Ok(value.try_into()?)))
    }

    /// Gives a standard option its value at a level.
    pub async fn set_option6(&self, level: OptionLevel6, option: &OptionSetting) -> Result<()> {
        let request = SetOptionValue6 {
            flags: 0,
            id: option.id,
            class_name: None,
            vendor_name: None,
            scope: level.into(),
            value: option_data(&option.value),
        };
        self.call(&request).await?;
        Ok(())
    }

    /// Takes the value of a standard option away from a level.
    pub async fn remove_option6(&self, level: OptionLevel6, id: u32) -> Result<()> {
        let request = RemoveOptionValue6 {
            flags: 0,
            id,
            class_name: None,
            vendor_name: None,
            scope: level.into(),
        };
        self.call(&request).await?;
        Ok(())
    }
}

fn enum_elements(prefix: Ipv6Addr, element_type: u16) -> EnumSubnetElements6 {
    EnumSubnetElements6 {
        prefix: prefix.into(),
        element_type: NdrEnum(element_type),
        resume_handle: 0,
        preferred_maximum: PAGE_BYTES,
    }
}
