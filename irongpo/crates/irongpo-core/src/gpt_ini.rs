use crate::{Encoding, Error, GpoVersion, IniFile, Result};

/// `gpt.ini`, in the folder of a policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GptIni {
    ini: IniFile,
    version: GpoVersion,
}

const GENERAL: &str = "General";
const VERSION: &str = "Version";

impl GptIni {
    /// That of a new policy.
    pub fn new(version: GpoVersion) -> Result<Self> {
        let mut ini = IniFile::new(Encoding::Ansi);
        ini.set(GENERAL, VERSION, &version.to_u32().to_string())?;
        Ok(Self { ini, version })
    }

    /// The version is required.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let ini = IniFile::parse(bytes)?;
        let version = ini
            .get(GENERAL, VERSION)
            .ok_or_else(|| Error::malformed("gpt.ini", "it has no version"))?;
        let version = GpoVersion::parse(version)?;
        Ok(Self { ini, version })
    }

    pub const fn version(&self) -> GpoVersion {
        self.version
    }

    pub fn set_version(&mut self, version: GpoVersion) -> Result<()> {
        self.ini.set(GENERAL, VERSION, &version.to_u32().to_string())?;
        self.version = version;
        Ok(())
    }

    /// All that is in the file.
    pub const fn ini(&self) -> &IniFile {
        &self.ini
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.ini.to_bytes()
    }
}
