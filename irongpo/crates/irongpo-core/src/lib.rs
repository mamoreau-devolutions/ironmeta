#![doc = include_str!("../README.md")]

mod access;
mod applied;
mod backup;
mod container;
mod descriptor;
mod dn;
mod edit;
mod error;
mod gpt_ini;
mod guid;
mod ini;
mod links;
mod loopback;
mod path;
mod permissions;
mod plan;
mod policy_files;
mod registry_policy;
mod restore;
mod scripts;
mod security_template;
mod text;
mod version;

pub use access::{Access, Right, Sid, check_access};
pub use applied::{
    AppliedPolicies, AppliedPolicy, Denial, Gpo, IgnoredLink, LinkIgnored, NotEvaluated, Outcome, Scope, ScopeKind,
    Target, applied_policies, scopes_of,
};
pub use backup::{Backup, BackupLink};
pub use container::{ContainerFlags, Extension, Extensions, GroupPolicyContainer, WmiFilterLink, extension};
use descriptor::set_permission;
pub use descriptor::{SysvolItem, is_same_security, is_sysvol_in_step, sysvol_descriptor};
pub use dn::{domain_of, is_same_dn};
pub use edit::{Edit, default_policy};
pub use error::{Error, Result};
pub use gpt_ini::GptIni;
pub use guid::Guid;
pub use ini::{IniFile, IniItem};
pub use links::{GpoLink, GpoLinks, blocks_inheritance};
pub use loopback::Loopback;
pub use path::{GpoPath, file};
pub use permissions::{AccountPermission, PermissionEntry, PermissionLevel, Permissions};
pub use plan::{AttributeChange, NewPolicy, Plan, Step, Warning};
pub use policy_files::{PolicyFile, PolicyFiles};
pub use registry_policy::{Instruction, RegistryEntry, RegistryPolicy, RegistryValue};
pub use restore::RestoreOptions;
pub use scripts::{PowerShellOrder, Script, ScriptEvent, ScriptLocation, Scripts};
pub use security_template::{ObjectSecurity, SecurityTemplate, section};
pub use text::Encoding;
use text::text_of;
pub use version::{GpoVersion, Side, Sides, VersionChange, VersionStep, Versions};

/// The largest file that is read, in bytes. Those of Windows have a few hundred KiB at most.
pub const MAX_FILE: usize = 32 * 1024 * 1024;
