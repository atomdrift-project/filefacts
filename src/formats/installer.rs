//! Self-extracting installers a PE carries in its own body: NSIS, Inno
//! Setup, PyInstaller, Nuitka one-file, IExpress cabinets and InstallShield
//! `ISSetupStream` launchers.
//!
//! Each format writes a marker its runtime looks for -- the NSIS
//! `0xDEADBEEF` first header beside its strings, Inno's setup-data banner,
//! PyInstaller's cookie, Nuitka's one-file runtime and compressed payload,
//! IExpress's UTF-16 `CABINET`/`RUNPROGRAM` resource names around a cabinet.
//! A marker inside an embedded image (`binary.embedded[]`) belongs to that
//! child, not to the host, so it is not counted here.
//!
//! `binary.installer = {kind, marker_offset}` names the installer and where
//! its data starts; a consumer that unpacks installers reads it. A
//! PyInstaller bundle adds `python_version` (`"3.11"`), the interpreter its
//! cookie names. An InstallShield launcher adds `entry_count` and `entries`
//! (`name`, absolute `offset`, `stored_size`) from its stream table, which
//! [`installshield`] decodes. An NSIS installer whose header decodes adds
//! `script`: its install commands, rendered and by kind (see
//! [`nsis::script`]); one that does not decode adds `script_error`, the
//! reason. An Inno Setup installer whose setup header decodes adds `setup`:
//! its version, product, password check, and any password the header itself
//! carries (see [`inno::setup`]).
//!
//! A file that also carries another installer's data lists it in `also`, in
//! the same shape: one format's marker, cheap to plant, must not hide the
//! installer that runs.

pub(crate) mod inno;
pub(crate) mod installshield;
pub(crate) mod nsis;

use memchr::memmem;
use serde_json::{Map, Value as JsonValue};

use super::embedded::EmbeddedBinary;
use crate::bytes::{u16_le, u32_be, u32_le};
use crate::output::Values;
use crate::value_key;

const NSIS_DEADBEEF: &[u8] = &[0xEF, 0xBE, 0xAD, 0xDE];
const NSIS_STRINGS: [&[u8]; 4] = [
    b"Nullsoft Install System",
    b"NSIS Error",
    b"nsis.sf.net/NSIS_Error",
    b"/NCRC",
];
const INNO_MARKER: &[u8] = b"Inno Setup Setup Data";
const PYINSTALLER_COOKIE: &[u8] = b"MEI\x0c\x0b\x0a\x0b\x0e";
const NUITKA_RUNTIME: &[u8] = b"NUITKA_ONEFILE_";
const NUITKA_PAYLOAD: &[u8] = b"KAY\x28\xb5\x2f\xfd";
const ZSTD_MAGIC: &[u8] = b"\x28\xb5\x2f\xfd";
/// Largest Nuitka table of contents, in bytes.
const NUITKA_MAX_TABLE: u64 = 16 * 1024 * 1024;
const CABINET: &[u8] = b"MSCF";

/// Emit `binary.installer` for the PE `data`, given its embedded images.
///
/// `ahead` holds the search when a reader already ran it over the same
/// bytes and images, and receives it otherwise: each marker is a pass over
/// the whole file, and a 60 MB bundle was searched three times.
pub(crate) fn emit(
    data: &[u8],
    embedded: &[EmbeddedBinary],
    ahead: Option<&std::sync::OnceLock<Found>>,
    values: &mut Values,
) {
    let own;
    let found = match ahead {
        Some(ahead) => ahead.get_or_init(|| find(data, embedded)),
        None => {
            own = find(data, embedded);
            &own
        }
    };
    let Some((kind, marker_offset)) = found.chosen else {
        return;
    };
    let mut obj = describe(data, kind, marker_offset);
    let also: Vec<JsonValue> = found
        .windows
        .iter()
        .copied()
        .filter(|&(other, _)| other != kind)
        .map(|(other, at)| (other, describe(data, other, Some(at))))
        // Inno's banner alone is only text; its setup block has checksums.
        .filter(|(other, obj)| *other != "inno" || obj.contains_key("setup"))
        .map(|(_, obj)| JsonValue::Object(obj))
        .collect();
    if !also.is_empty() {
        obj.insert("also".into(), JsonValue::Array(also));
    }
    values.insert_key(value_key!("binary.installer"), JsonValue::Object(obj));
}

/// Emit `binary.installer` for cross-platform self-extracting Python bundles
/// (PyInstaller, Nuitka) carried inside an ELF or Mach-O host.
///
/// Windows-only installer formats (NSIS, Inno Setup, InstallShield, IExpress)
/// are intentionally excluded here so native Unix tools that carry their
/// signature strings (for example `innoextract` or scanners) are not
/// misclassified as Windows installers.
pub(crate) fn emit_python_bundle(data: &[u8], embedded: &[EmbeddedBinary], values: &mut Values) {
    let Some((kind, marker_offset)) = detect_python_bundle(data, embedded) else {
        return;
    };
    let obj = describe(data, kind, marker_offset);
    values.insert_key(value_key!("binary.installer"), JsonValue::Object(obj));
}

/// The `binary.installer` facts of the `kind` installer at `marker_offset`.
fn describe(
    data: &[u8],
    kind: &'static str,
    marker_offset: Option<usize>,
) -> Map<String, JsonValue> {
    let mut obj = Map::new();
    obj.insert("kind".into(), kind.into());
    if let Some(offset) = marker_offset {
        obj.insert("marker_offset".into(), offset.into());
        if kind == "pyinstaller"
            && let Some(version) = pyinstaller_python_version(data, offset)
        {
            obj.insert("python_version".into(), version.into());
        }
        if kind == "installshield" {
            installshield_values(data, offset, &mut obj);
        }
    }
    if kind == "inno" {
        match inno::setup(data) {
            Ok(setup) => {
                obj.insert("setup".into(), inno::values(&setup));
            }
            Err(error) => {
                tracing::debug!(target: "filefacts::inno", %error, "Inno setup header not decoded");
            }
        }
    }
    if kind == "nsis" {
        match nsis::script(data) {
            Ok(script) => {
                obj.insert("script".into(), nsis::values(&script));
            }
            Err(error) => {
                tracing::debug!(target: "filefacts::nsis", %error, "NSIS install script not decoded");
                obj.insert("script_error".into(), error.to_string().into());
            }
        }
    }
    obj
}

/// Most `ISSetupStream` entries listed in the values.
const MAX_LISTED_ENTRIES: usize = 512;

/// The `ISSetupStream` table at `offset`: its entry count and entries.
fn installshield_values(data: &[u8], offset: usize, obj: &mut Map<String, JsonValue>) {
    let Some(listing) = data
        .get(offset..)
        .and_then(|stream| installshield::entries(stream).ok())
    else {
        return;
    };
    obj.insert("entry_count".into(), listing.declared.into());
    obj.insert("complete".into(), listing.complete.into());
    let entries = listing
        .entries
        .iter()
        .take(MAX_LISTED_ENTRIES)
        .map(|entry| {
            let mut item = Map::new();
            item.insert("name".into(), entry.name.clone().into());
            item.insert("offset".into(), offset.saturating_add(entry.offset).into());
            item.insert("stored_size".into(), entry.stored_size.into());
            JsonValue::Object(item)
        })
        .collect();
    obj.insert("entries".into(), JsonValue::Array(entries));
}

/// The Python version a PyInstaller cookie at `cookie` names: a big-endian
/// `u32` 20 bytes in, `major * 100 + minor` (`311`), or `major * 10 + minor`
/// before Python 3.10 (`27`, `39`).
fn pyinstaller_python_version(data: &[u8], cookie: usize) -> Option<String> {
    let encoded = u32_be(data, cookie.checked_add(20)?)?;
    let (major, minor) = if encoded >= 100 {
        (encoded / 100, encoded % 100)
    } else {
        (encoded / 10, encoded % 10)
    };
    (2..=3).contains(&major).then(|| format!("{major}.{minor}"))
}

/// What a search of a PE for the installers it carries found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Found {
    /// Each Windows installer format present, most telling first.
    windows: Vec<(&'static str, usize)>,
    /// The installer `binary.installer` names: its kind and the offset of
    /// the marker its data starts at.
    pub(crate) chosen: Option<(&'static str, Option<usize>)>,
}

/// Search the PE `data` for installers outside its `embedded` images.
pub(crate) fn find(data: &[u8], embedded: &[EmbeddedBinary]) -> Found {
    let windows = windows_installers(data, embedded);
    let chosen = match windows.first() {
        Some(&(kind, at)) => Some((kind, Some(at))),
        None => detect_other(data, embedded),
    };
    Found { windows, chosen }
}

/// The installer kind and the offset of the marker its data starts at.
#[cfg(test)]
pub(crate) fn detect(
    data: &[u8],
    embedded: &[EmbeddedBinary],
) -> Option<(&'static str, Option<usize>)> {
    find(data, embedded).chosen
}

/// The installer of a PE that holds none of [`windows_installers`].
fn detect_other(data: &[u8], embedded: &[EmbeddedBinary]) -> Option<(&'static str, Option<usize>)> {
    if let Some(at) = marker_outside(data, NSIS_DEADBEEF, embedded)
        && NSIS_STRINGS
            .iter()
            .any(|s| marker_outside(data, s, embedded).is_some())
    {
        return Some(("nsis", Some(at)));
    }
    if let Some(bundle) = detect_python_bundle(data, embedded) {
        return Some(bundle);
    }
    if let Some(at) = iexpress_cabinet(data, embedded) {
        return Some(("iexpress", Some(at)));
    }
    None
}

/// Each Windows installer format whose data `data` holds outside its embedded
/// images, with its marker's offset, most telling first.
///
/// A first header where NSIS's own stub looks for it comes before an
/// `ISSetupStream` or an Inno banner, either of which may be a stored member's
/// bytes.
fn windows_installers(data: &[u8], embedded: &[EmbeddedBinary]) -> Vec<(&'static str, usize)> {
    let outside = |marker: &[u8]| marker_outside(data, marker, embedded);
    let nsis = nsis::first_header(data)
        .filter(|&at| {
            !inside_image(at, embedded) && NSIS_STRINGS.iter().any(|s| outside(s).is_some())
        })
        .map(|header| ("nsis", header + 4));
    let installshield = installshield::find(data)
        .filter(|&at| !inside_image(at, embedded))
        .map(|at| ("installshield", at));
    let inno = outside(INNO_MARKER).map(|at| ("inno", at));
    [nsis, installshield, inno].into_iter().flatten().collect()
}

/// Detect cross-platform Python single-file bundles (PyInstaller and Nuitka)
/// outside embedded child images.
///
/// PyInstaller appends its CArchive cookie near the end of the binary, so
/// the last one is taken, as PyInstaller's own bootloader and
/// `unpack::pyinstaller` take it, ignoring any earlier copy of the magic
/// bytes.
pub(crate) fn detect_python_bundle(
    data: &[u8],
    embedded: &[EmbeddedBinary],
) -> Option<(&'static str, Option<usize>)> {
    if let Some(at) = last_marker_outside(data, PYINSTALLER_COOKIE, embedded)
        .or_else(|| unmarked_pyinstaller_cookie(data, embedded))
    {
        return Some(("pyinstaller", Some(at)));
    }
    if marker_outside(data, NUITKA_RUNTIME, embedded).is_some()
        && let Some(at) = marker_outside(data, NUITKA_PAYLOAD, embedded)
            .or_else(|| nuitka_table_outside(data, embedded))
    {
        return Some(("nuitka", Some(at)));
    }
    None
}

/// The last PyInstaller 2.1+ cookie, outside raw embedded images, recognized
/// by its layout instead of its magic, which a rebuilt bootloader can change.
/// The archive is its entries, a table of contents and the cookie, so its
/// length is the table's offset plus the table's length plus the cookie's;
/// the cookie also names the Python version and library.
fn unmarked_pyinstaller_cookie(data: &[u8], embedded: &[EmbeddedBinary]) -> Option<usize> {
    const FIELDS: usize = 24;
    const COOKIE: u32 = 88;
    let valid = |at: usize| {
        let [package, table, table_size, version] =
            [8, 12, 16, 20].map(|field| u32_be(data, at + field).unwrap_or(0));
        table_size > 0
            && table
                .checked_add(table_size)
                .and_then(|n| n.checked_add(COOKIE))
                == Some(package)
            && usize::try_from(package).is_ok_and(|size| size <= at + COOKIE as usize)
            && matches!(version, 20..=39 | 300..=399)
    };
    // The last cookie, found searching forwards: memmem runs several times
    // faster that way, and both passes over a 40 MB library were 16 ms of
    // its extraction searching backwards. Of one name's two readings the
    // nearer (`python`) is preferred, as it was when it was met first.
    memmem::find_iter(data, b"ython")
        // The library name starts with `python`, `Python` or `libpython`.
        .flat_map(|at| [4, 1].map(|before| at.checked_sub(FIELDS + before)))
        .flatten()
        .filter(|&at| valid(at) && !inside_image(at, embedded))
        .last()
}

/// The first Nuitka 4 payload that does not lie inside a raw embedded image.
/// Release builds write no marker, but the layout checks itself: `u64` sizes
/// of a table of contents and of the body, the table, then a body that is a
/// Zstandard frame and fits in the file.
fn nuitka_table_outside(data: &[u8], embedded: &[EmbeddedBinary]) -> Option<usize> {
    let body = |at: usize| {
        let (table_size, rest) = data.get(at..)?.split_first_chunk::<8>()?;
        let table_size = u64::from_le_bytes(*table_size);
        if table_size > NUITKA_MAX_TABLE {
            return None;
        }
        let (body_size, rest) = rest.split_first_chunk::<8>()?;
        rest.get(usize::try_from(table_size).ok()?..)
            .filter(|body| body.starts_with(ZSTD_MAGIC))?
            .get(..usize::try_from(u64::from_le_bytes(*body_size)).ok()?)
    };
    (0..data.len()).find(|&at| body(at).is_some() && !inside_image(at, embedded))
}

/// The first `marker` that does not lie inside a raw embedded image.
fn marker_outside(data: &[u8], marker: &[u8], embedded: &[EmbeddedBinary]) -> Option<usize> {
    memmem::find_iter(data, marker).find(|&offset| !inside_image(offset, embedded))
}

/// The last `marker` that does not lie inside a raw embedded image.
fn last_marker_outside(data: &[u8], marker: &[u8], embedded: &[EmbeddedBinary]) -> Option<usize> {
    memmem::find_iter(data, marker)
        .filter(|&offset| !inside_image(offset, embedded))
        .last()
}

fn inside_image(offset: usize, embedded: &[EmbeddedBinary]) -> bool {
    embedded.iter().any(|image| {
        image.encoding.is_none()
            && offset >= image.offset
            && offset < image.offset.saturating_add(image.size)
    })
}

/// IExpress stores its format-mandated `CABINET` and `RUNPROGRAM` resource
/// names as UTF-16. Both are required, and a bounded, structurally plausible
/// cabinet, rather than inferring a bundle from a vendor string or bare
/// `MSCF` bytes.
fn iexpress_cabinet(data: &[u8], embedded: &[EmbeddedBinary]) -> Option<usize> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    for name in ["CABINET", "RUNPROGRAM"] {
        let marker: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        marker_outside(data, &marker, embedded)?;
    }
    memmem::find_iter(data, CABINET).find(|&offset| {
        if inside_image(offset, embedded) {
            return false;
        }
        let Some(header) = data.get(offset..offset.saturating_add(36)) else {
            return false;
        };
        let (Some(len), Some(files)) = (u32_le(header, 8), u32_le(header, 16)) else {
            return false;
        };
        let (Ok(len), Ok(files)) = (usize::try_from(len), usize::try_from(files)) else {
            return false;
        };
        header.get(4..8) == Some(&[0; 4])
            && header.get(24..26) == Some(&[3, 1])
            && len >= 36
            && files >= 36
            && files < len
            && u16_le(header, 26).is_some_and(|folders| folders > 0)
            && u16_le(header, 28).is_some_and(|count| count > 0)
            && data.get(offset..offset.saturating_add(len)).is_some()
    })
}

#[cfg(test)]
mod tests;
