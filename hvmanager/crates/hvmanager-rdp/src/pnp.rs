//! Plug and Play devices of this computer that an enhanced session can use ([MS-RDPEPNP]): media players and phones
//! (MTP), and cameras (PTP). IronRDP has their backend; only Windows has such devices.
//!
//! [MS-RDPEPNP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpepnp/

use ironrdp_client::pnp::{PnpConfig, local_devices};

/// A Plug and Play device of this computer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PnpDevice {
    /// The instance ID of the device.
    pub id: String,
    pub name: String,
}

/// The devices that a session can have. It can take a while.
pub fn pnp_devices() -> std::io::Result<Vec<PnpDevice>> {
    Ok(local_devices()?
        .into_iter()
        .map(|device| PnpDevice {
            id: device.instance_id,
            name: device.name,
        })
        .collect())
}

/// The redirection of the devices with the instance IDs `ids`: `None` when none of them is there.
pub(crate) fn config(ids: &[String]) -> Option<PnpConfig> {
    PnpConfig::native(ids)
}
