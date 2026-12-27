//! Disk use per file is not traced on Linux; the protocol names the type.

/// Disk bytes one process moved for one file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileIo {
    pub pid: u32,
    pub path: Option<String>,
    pub read: u64,
    pub write: u64,
}
