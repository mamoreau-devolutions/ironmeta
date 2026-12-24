use std::collections::HashSet;

use crate::{Error, GptIni, RegistryPolicy, Result, Scripts, SecurityTemplate, Side, file, path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyFile {
    /// Below the folder of the policy, such as `Machine\registry.pol`.
    pub path: String,
    pub data: Vec<u8>,
}

/// All that a policy has in SYSVOL, also files that are not known here.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PolicyFiles {
    files: Vec<PolicyFile>,
    folders: Vec<String>,
}

impl PolicyFiles {
    /// Takes files and folders whose paths stay in the folder of the policy, and of which no two are the same for Windows.
    pub fn new(files: Vec<PolicyFile>, folders: Vec<String>) -> Result<Self> {
        let mut known = HashSet::new();
        for name in files.iter().map(|file| &file.path).chain(&folders) {
            path::names(name)?;
            if !known.insert(name.replace('/', "\\").to_lowercase()) {
                return Err(Error::malformed("policy", format!("two files {name:?}")));
            }
        }
        Ok(Self { files, folders })
    }

    pub fn files(&self) -> &[PolicyFile] {
        &self.files
    }

    /// Writes or deletes a file. One that is there keeps its name, which may differ in case.
    pub(crate) fn set(&mut self, path: &str, data: Option<Vec<u8>>) {
        let at = self
            .files
            .iter()
            .position(|file| file.path.to_lowercase() == path.to_lowercase());
        match (at, data) {
            (Some(at), Some(data)) => {
                if let Some(file) = self.files.get_mut(at) {
                    file.data = data;
                }
            }
            (Some(at), None) => drop(self.files.remove(at)),
            (None, Some(data)) => self.files.push(PolicyFile {
                path: path.to_owned(),
                data,
            }),
            (None, None) => {}
        }
    }

    /// The folders, also those without files.
    pub fn folders(&self) -> &[String] {
        &self.folders
    }

    /// The data of a file, whatever the case of its path.
    pub fn get(&self, path: &str) -> Option<&[u8]> {
        self.files
            .iter()
            .find(|file| file.path.to_lowercase() == path.to_lowercase())
            .map(|file| file.data.as_slice())
    }

    pub fn gpt_ini(&self) -> Result<Option<GptIni>> {
        self.get(file::GPT_INI).map(GptIni::parse).transpose()
    }

    pub fn registry(&self, side: Side) -> Result<Option<RegistryPolicy>> {
        self.of_side(side, file::REGISTRY_POLICY)
            .map(RegistryPolicy::parse)
            .transpose()
    }

    pub fn security_template(&self) -> Result<Option<SecurityTemplate>> {
        self.of_side(Side::Machine, file::SECURITY_TEMPLATE)
            .map(SecurityTemplate::parse)
            .transpose()
    }

    pub fn scripts(&self, side: Side) -> Result<Option<Scripts>> {
        self.of_side(side, file::SCRIPTS).map(Scripts::parse).transpose()
    }

    pub fn power_shell_scripts(&self, side: Side) -> Result<Option<Scripts>> {
        self.of_side(side, file::POWERSHELL_SCRIPTS)
            .map(Scripts::parse)
            .transpose()
    }

    fn of_side(&self, side: Side, path: &str) -> Option<&[u8]> {
        self.get(&format!("{}\\{path}", side.folder()))
    }
}
