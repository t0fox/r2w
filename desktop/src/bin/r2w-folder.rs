//! Помощник установщика. SCM запустит выбранный файл от имени LocalSystem.
//! Создаём недостающие каталоги сразу с итоговыми ACL. Не меняем владельца
//! существующих данных, не следуем точкам подключения, не пишем в реестр и SCM.
#![windows_subsystem = "windows"]
use std::{
    ffi::{OsStr, c_void},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr::null_mut,
};
use windows_sys::{
    Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
    },
    core::w,
};

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn trusted(sid: PSID) -> bool {
    let mut raw = null_mut();
    unsafe {
        if sid.is_null() || ConvertSidToStringSidW(sid, &mut raw) == 0 {
            return false;
        }
        let _owned = Local(raw.cast());
        let mut len = 0;
        while *raw.add(len) != 0 {
            len += 1
        }
        let name = String::from_utf16_lossy(std::slice::from_raw_parts(raw, len));
        matches!(
            name.as_str(),
            "S-1-5-18" | "S-1-5-32-544" |
            // В Windows владельцем Program Files служит установщик модулей Windows.
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
        )
    }
}
fn protected(name: &[u16], leaf: bool) -> bool {
    unsafe {
        let (mut owner, mut acl, mut descriptor) = (null_mut(), null_mut(), null_mut());
        if GetNamedSecurityInfoW(
            name.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        ) != 0
        {
            return false;
        }
        let _sd = Local(descriptor);
        if acl.is_null() || !trusted(owner) {
            return false;
        }
        let mut forbidden = GENERIC_ALL | WRITE_DAC | WRITE_OWNER | DELETE | FILE_DELETE_CHILD;
        if leaf {
            forbidden |= GENERIC_WRITE
                | FILE_ADD_FILE
                | FILE_ADD_SUBDIRECTORY
                | FILE_WRITE_ATTRIBUTES
                | FILE_WRITE_EA
        }
        for i in 0..(*acl).AceCount {
            let mut raw = null_mut();
            if GetAce(acl, i.into(), &mut raw) == 0 {
                return false;
            }
            let header = &*raw.cast::<ACE_HEADER>();
            if u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0 || header.AceType == 1 {
                continue;
            }
            // Поддерживаются только обычные разрешающие и запрещающие записи ACE.
            if header.AceType != 0 {
                return false;
            }
            let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
            if (*ace).Mask & forbidden != 0
                && !trusted(std::ptr::addr_of_mut!((*ace).SidStart).cast())
            {
                return false;
            }
        }
        true
    }
}
fn create(name: &[u16]) -> bool {
    unsafe {
        let mut sd = null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w!("O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        ) == 0
        {
            return false;
        }
        let _sd = Local(sd);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        CreateDirectoryW(name.as_ptr(), &attributes) != 0
    }
}
fn valid(path: &str) -> bool {
    let b = path.as_bytes();
    if b.len() < 4
        || !b[0].is_ascii_alphabetic()
        || &b[1..3] != b":\\"
        || path.encode_utf16().count() > 190
    {
        return false;
    }
    path[3..].split('\\').all(|part| {
        let stem = part
            .split('.')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_uppercase();
        !part.is_empty()
            && !part.ends_with(['.', ' '])
            && !part.contains(['/', ':', '*', '?', '"', '<', '>', '|', '%'])
            && !part.chars().any(|c| c.is_control())
            && !matches!(stem.as_str(), "CON" | "PRN" | "NUL" | "AUX")
            && !(stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.as_bytes()[3].is_ascii_digit())
    })
}
fn prepare(folder: &str, installed: bool, check_only: bool) -> Result<(), i32> {
    if !valid(folder) {
        return Err(10);
    }
    let root = wide(OsStr::new(&folder[..3]));
    if unsafe { GetDriveTypeW(root.as_ptr()) } != 3 {
        return Err(11);
    }
    let path = Path::new(folder);
    let mut cur = PathBuf::new();
    for part in path.components() {
        cur.push(part);
        if !cur.has_root() {
            continue;
        }
        let name = wide(cur.as_os_str());
        let flags = unsafe { GetFileAttributesW(name.as_ptr()) };
        if flags == INVALID_FILE_ATTRIBUTES {
            if installed || std::io::Error::last_os_error().kind() != std::io::ErrorKind::NotFound {
                return Err(12);
            }
            if check_only {
                return Ok(());
            }
            if !create(&name) {
                return Err(13);
            }
        } else if flags & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
            != FILE_ATTRIBUTE_DIRECTORY
        {
            return Err(14);
        }
        if !protected(&name, cur == path) {
            return Err(15);
        }
    }
    if !installed && std::fs::read_dir(path).map_err(|_| 16)?.next().is_some() {
        return Err(17);
    }
    Ok(())
}
fn main() {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    let path = args.next().unwrap_or_default();
    let existing = args.next().unwrap_or_default();
    if !existing.is_empty() && !existing.eq_ignore_ascii_case(&path) {
        let a = existing.to_lowercase() + "\\";
        let b = path.to_lowercase() + "\\";
        if a.starts_with(&b) || b.starts_with(&a) {
            std::process::exit(18)
        }
    }
    if let Err(code) = prepare(&path, path.eq_ignore_ascii_case(&existing), mode == "check") {
        std::process::exit(code)
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn install_directories() {
        for path in [r"D:\Apps\R2W Desktop", r"C:\Программы\R2W"] {
            assert!(super::valid(path));
        }
        for path in [
            r"C:\",
            r"\\server\app",
            r"C:\a\..\Windows",
            r"C:\temp\AUX.txt",
            r"D:\App.",
            r"D:\folder:stream",
            r"C:\%temp%",
        ] {
            assert!(!super::valid(path));
        }
    }
}
