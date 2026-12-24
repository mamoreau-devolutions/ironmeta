use std::fmt;

use crate::{GpoPath, GpoVersion, Guid, PolicyFiles, Result, Side, Sides, file, text_of};

/// What a change will do, step by step, before anything is done. [`Display`](fmt::Display) shows it, one line for each step.
///
/// The steps are in an order that can be interrupted: until the last one, the versions of the policy are apart, or its
/// `gpt.ini` is missing, or it has no links.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    pub steps: Vec<Step>,
    /// What to know before doing it.
    pub warnings: Vec<Warning>,
}

/// The paths are below the share with SYSVOL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Adds an object to the directory. One that is there already is an error.
    AddObject {
        dn: String,
        attributes: Vec<(String, Vec<u8>)>,
    },
    /// Changes attributes in one modification, which the directory refuses when one of them is not what it was.
    ModifyObject {
        dn: String,
        changes: Vec<AttributeChange>,
    },
    /// Changes the access list. The directory cannot compare it: it is read again just before.
    SetSecurity {
        dn: String,
        from: Vec<u8>,
        to: Vec<u8>,
        /// For which account.
        account: String,
    },
    /// Deletes an object and those below it.
    DeleteObject {
        dn: String,
    },
    /// Makes a folder, unless it is there.
    CreateFolder {
        path: String,
    },
    /// Gives a folder, and everything in it, the access list that goes with that of the policy in the directory.
    SecureFolder {
        path: String,
        dn: String,
    },
    /// Writes a file, new or over the old one.
    WriteFile {
        path: String,
        data: Vec<u8>,
    },
    DeleteFile {
        path: String,
    },
    /// Deletes a folder with everything in it.
    DeleteFolder {
        path: String,
    },
}

/// One attribute with one value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeChange {
    pub name: String,
    /// What it must be now. `None` when it is not there.
    pub from: Option<Vec<u8>>,
    /// `None` to delete it.
    pub to: Option<Vec<u8>>,
}

impl AttributeChange {
    /// `None` when nothing changes. An empty value is that of an attribute to delete.
    pub fn new(attributes: &[(String, Vec<u8>)], name: &str, to: &str) -> Option<Self> {
        let from = attributes
            .iter()
            .find(|(other, _)| other.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.clone());
        let to = (!to.is_empty()).then(|| to.as_bytes().to_vec());
        (from != to).then(|| Self {
            name: name.to_owned(),
            from,
            to,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Warning {
    /// These sides were apart before the change, and stay so: another change was interrupted, or is on its way between
    /// domain controllers.
    Apart(Sides),
    /// The files may be those of before a change that was interrupted. Look at the settings after the repair.
    FilesMayBeOld,
    /// The settings of the policy are gone. After the repair, computers take them off: restore a backup instead.
    SettingsLost,
    /// Another domain controller may have what is missing here, or somebody is making the policy now.
    MayBeOnItsWay,
    /// Computers may no longer read the policy, which they must also for the settings of users.
    NotReadableByComputers,
    /// No account gets the policy any more.
    AppliesToNobody,
    /// An account of another domain in a backup, for which the map says nothing. It is kept.
    AccountNotMapped { place: String, account: String },
    /// The path of another computer in a backup, for which the map says nothing. It is kept.
    PathNotMapped { place: String, path: String },
    /// A file of a backup in which accounts and paths are not looked for.
    FileNotSearched(String),
    /// The policy gets the permissions of any new policy, or keeps those that it has: the backup has none, or they are not
    /// wanted. It may apply to more accounts than before.
    PermissionsLeftOut,
    /// The policy does not get its WMI filter, which is in another domain, and applies without it.
    WmiFilterLeftOut,
}

impl fmt::Display for Warning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Apart(sides) => write!(f, "the versions were apart before, and stay so: {sides}"),
            Self::FilesMayBeOld => f.write_str("the files may be those of before the interrupted change"),
            Self::SettingsLost => f.write_str("the settings are gone, and computers will take them off"),
            Self::MayBeOnItsWay => f.write_str("another domain controller may have what is missing here"),
            Self::NotReadableByComputers => f.write_str("computers may no longer read the policy, also for users"),
            Self::AppliesToNobody => f.write_str("the policy applies to nobody"),
            Self::AccountNotMapped { place, account } => write!(f, "{place}: account {account} is not in the map"),
            Self::PathNotMapped { place, path } => write!(f, "{place}: path {path} is not in the map"),
            Self::FileNotSearched(path) => write!(f, "{path}: accounts and paths are not looked for"),
            Self::PermissionsLeftOut => f.write_str("the permissions of the backup are not restored"),
            Self::WmiFilterLeftOut => f.write_str("the WMI filter is in another domain, and is left out"),
        }
    }
}

struct Value<'a>(Option<&'a [u8]>);

impl fmt::Display for Value<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            None => f.write_str("nothing"),
            Some(value) => match text_of(value) {
                Some(text) => write!(f, "{text:?}"),
                None => write!(f, "{} bytes", value.len()),
            },
        }
    }
}

impl fmt::Display for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AddObject { dn, attributes } => {
                write!(f, "directory: add {dn}")?;
                for (index, (name, value)) in attributes.iter().enumerate() {
                    let before = if index == 0 { ": " } else { ", " };
                    write!(f, "{before}{name} {}", Value(Some(value)))?;
                }
                Ok(())
            }
            Self::ModifyObject { dn, changes } => {
                write!(f, "directory: change {dn}")?;
                for (index, change) in changes.iter().enumerate() {
                    let before = if index == 0 { ": " } else { ", " };
                    let (from, to) = (Value(change.from.as_deref()), Value(change.to.as_deref()));
                    write!(f, "{before}{} from {from} to {to}", change.name)?;
                }
                Ok(())
            }
            Self::SetSecurity { dn, account, .. } => write!(f, "directory: permissions of {account} on {dn}"),
            Self::DeleteObject { dn } => write!(f, "directory: delete {dn}, with what is below"),
            Self::CreateFolder { path } => write!(f, "SYSVOL: create the folder {path}"),
            Self::SecureFolder { path, .. } => write!(f, "SYSVOL: permissions of {path} as in the directory"),
            Self::WriteFile { path, data } => write!(f, "SYSVOL: write {path}, {} bytes", data.len()),
            Self::DeleteFile { path } => write!(f, "SYSVOL: delete {path}"),
            Self::DeleteFolder { path } => write!(f, "SYSVOL: delete {path}, with what is in it"),
        }
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.steps.iter().try_for_each(|step| writeln!(f, "{step}"))?;
        self.warnings
            .iter()
            .try_for_each(|warning| writeln!(f, "warning: {warning}"))
    }
}

/// A policy that is not there yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPolicy {
    pub dn: String,
    /// The DNS name of the domain.
    pub domain: String,
    pub id: Guid,
    /// `displayName`
    pub name: String,
    pub version: GpoVersion,
    /// More attributes, such as the lists of extensions. Not those that every policy has.
    pub attributes: Vec<(String, Vec<u8>)>,
    /// Without `gpt.ini`.
    pub files: PolicyFiles,
}

/// The largest `displayName`.
const MAX_NAME: usize = 256;

pub(crate) fn check_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(crate::Error::not_writable("name", format!("{name:?}")));
    }
    Ok(())
}

impl NewPolicy {
    /// Makes the policy. It has no links, and no `gpt.ini` until the last step.
    pub fn plan(&self) -> Result<Plan> {
        check_name(&self.name)?;
        let path = GpoPath::new(&self.domain, self.id)?;
        let folder = path.folder();
        let mut attributes = vec![
            ("objectClass".to_owned(), b"groupPolicyContainer".to_vec()),
            ("displayName".to_owned(), self.name.clone().into_bytes()),
            ("gPCFileSysPath".to_owned(), path.to_string().into_bytes()),
            ("gPCFunctionalityVersion".to_owned(), b"2".to_vec()),
            ("showInAdvancedViewOnly".to_owned(), b"TRUE".to_vec()),
            ("versionNumber".to_owned(), self.version.to_attribute().into_bytes()),
        ];
        attributes.extend(self.attributes.iter().cloned());
        if !attributes.iter().any(|(name, _)| name.eq_ignore_ascii_case("flags")) {
            attributes.push(("flags".to_owned(), b"0".to_vec()));
        }
        let mut steps = vec![Step::AddObject {
            dn: self.dn.clone(),
            attributes,
        }];
        for side in [Side::Machine, Side::User] {
            steps.push(Step::AddObject {
                dn: format!("CN={},{}", side.folder(), self.dn),
                attributes: vec![("objectClass".to_owned(), b"container".to_vec())],
            });
        }
        steps.extend(folder_steps(&folder, &self.dn));
        let mut known = vec!["machine".to_owned(), "user".to_owned()];
        for path in self.files.folders() {
            add_folder(&mut steps, &mut known, &folder, path);
        }
        for file in self.files.files() {
            add_parents(&mut steps, &mut known, &folder, &file.path);
            steps.push(Step::WriteFile {
                path: format!(r"{folder}\{}", file.path),
                data: file.data.clone(),
            });
        }
        steps.push(gpt_ini(&folder, self.version)?);
        Ok(Plan {
            steps,
            warnings: Vec::new(),
        })
    }
}

/// The folder of a policy, and those of its sides. The access list comes first: what is made later inherits it.
fn folder_steps(folder: &str, dn: &str) -> Vec<Step> {
    let create = |path: String| Step::CreateFolder { path };
    vec![
        create(folder.to_owned()),
        Step::SecureFolder {
            path: folder.to_owned(),
            dn: dn.to_owned(),
        },
        create(format!(r"{folder}\Machine")),
        create(format!(r"{folder}\User")),
    ]
}

fn gpt_ini(folder: &str, version: GpoVersion) -> Result<Step> {
    Ok(Step::WriteFile {
        path: format!(r"{folder}\{}", file::GPT_INI),
        data: crate::GptIni::new(version)?.to_bytes(),
    })
}

/// The files that a policy must have, for one that lost them or never got them.
pub(crate) fn folder_again(folder: &str, dn: &str, version: GpoVersion) -> Result<Vec<Step>> {
    let mut steps = folder_steps(folder, dn);
    steps.push(gpt_ini(folder, version)?);
    Ok(steps)
}

pub(crate) fn add_folder(steps: &mut Vec<Step>, known: &mut Vec<String>, folder: &str, path: &str) {
    add_parents(steps, known, folder, path);
    if !known.contains(&path.to_lowercase()) {
        known.push(path.to_lowercase());
        steps.push(Step::CreateFolder {
            path: format!(r"{folder}\{path}"),
        });
    }
}

/// Makes the folders that a file needs.
pub(crate) fn add_parents(steps: &mut Vec<Step>, known: &mut Vec<String>, folder: &str, path: &str) {
    if let Some((parent, _)) = path.rsplit_once('\\') {
        add_folder(steps, known, folder, parent);
    }
}
