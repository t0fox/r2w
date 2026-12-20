//! Файловое окно живёт вне потока панели. Импорт дополняет только черновик.
use crate::{D, Panel};
use engine::Exclusions;
use slint::ComponentHandle;
use std::{
    ffi::OsString,
    fs::File,
    io::{self, Write},
    os::windows::ffi::OsStringExt,
    path::PathBuf,
};
use windows_sys::{Win32::UI::Controls::Dialogs::*, core::w};

fn select(export: bool) -> io::Result<Vec<PathBuf>> {
    let mut buffer = vec![0u16; 32768];
    if export {
        for (c, byte) in buffer.iter_mut().zip("r2w-exclusions.txt".encode_utf16()) {
            *c = byte;
        }
    }
    let mut dialog = OPENFILENAMEW {
        lStructSize: size_of::<OPENFILENAMEW>() as u32,
        lpstrFile: buffer.as_mut_ptr(),
        nMaxFile: buffer.len() as u32,
        lpstrDefExt: w!("txt"),
        lpstrFilter: w!("Текстовые файлы (*.txt)\0*.txt\0"),
        Flags: OFN_NOCHANGEDIR
            | OFN_EXPLORER
            | OFN_PATHMUSTEXIST
            | OFN_DONTADDTORECENT
            | OFN_HIDEREADONLY
            | if export {
                OFN_NOTESTFILECREATE
            } else {
                OFN_FILEMUSTEXIST | OFN_ALLOWMULTISELECT
            },
        ..Default::default()
    };
    // OPENFILENAMEW ссылается на буфер потока до завершения системного диалога.
    let ok = unsafe {
        if export {
            GetSaveFileNameW(&mut dialog)
        } else {
            GetOpenFileNameW(&mut dialog)
        }
    };
    if ok == 0 {
        return match unsafe { CommDlgExtendedError() } {
            0 => Ok(vec![]),
            n => Err(io::Error::other(format!("Ошибка выбора файла ({n})"))),
        };
    }
    let mut paths = buffer
        .split(|&v| v == 0)
        .take_while(|s| !s.is_empty())
        .map(|s| PathBuf::from(OsString::from_wide(s)));
    let first = paths.next().ok_or(io::ErrorKind::InvalidInput)?;
    let names = paths.map(|s| first.join(s)).collect::<Vec<_>>();
    Ok(if names.is_empty() { vec![first] } else { names })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    ImportExclusions,
    ExportExclusions,
    ImportGeneva,
}

fn transfer(action: Action, mut text: String) -> io::Result<Option<String>> {
    let files = select(action == Action::ExportExclusions)?;
    if files.is_empty() {
        return Ok(None);
    }
    if action == Action::ExportExclusions {
        let mut file = File::create_new(&files[0]).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                io::Error::other("Файл уже существует. Выберите другое имя.")
            } else {
                e
            }
        })?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
    } else {
        for path in files {
            let file = File::open(path)?;
            if !file.metadata()?.is_file() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            text = if action == Action::ImportGeneva {
                crate::view::geneva::append(text, file)?
            } else {
                Exclusions::import_text(text, file)?
            };
        }
    }
    Ok(Some(text))
}

pub fn start(ui: &Panel, export: bool) {
    let action = if export {
        Action::ExportExclusions
    } else {
        Action::ImportExclusions
    };
    start_dialog(ui, action);
}

pub fn import_geneva(ui: &Panel) {
    start_dialog(ui, Action::ImportGeneva);
}

fn start_dialog(ui: &Panel, action: Action) {
    let d = ui.global::<D>();
    if d.get_file_pending() {
        return;
    }
    d.set_file_pending(true);
    let draft = move |d: &D| {
        if action == Action::ImportGeneva {
            d.get_geneva_text()
        } else {
            d.get_exclusions_text()
        }
    };
    let initial = draft(&d).to_string();
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let result = transfer(action, initial.clone());
        let _ = weak.upgrade_in_event_loop(move |ui| {
            let d = ui.global::<D>();
            d.set_file_pending(false);
            let (message, error) = match result {
                Ok(None) => return,
                Ok(Some(_)) if action == Action::ExportExclusions => {
                    ("Список сохранён в TXT".to_owned(), false)
                }
                Ok(Some(_)) if draft(&d).as_str() != initial => {
                    ("Список изменился. Повторите импорт.".to_owned(), true)
                }
                Ok(Some(text)) => {
                    if action == Action::ImportGeneva {
                        d.set_geneva_text(text.into());
                    } else {
                        d.set_exclusions_text(text.into());
                        d.set_exclusions_dirty(true);
                    }
                    ("Проверьте правила и нажмите «Сохранить».".to_owned(), false)
                }
                Err(e) => (e.to_string(), true),
            };
            if action == Action::ImportGeneva {
                d.set_geneva_error(if error { message.as_str() } else { "" }.into());
                d.set_geneva_notice(if error { "" } else { message.as_str() }.into());
            } else {
                d.set_exclusions_message(message.into());
                d.set_exclusions_invalid(error);
            }
        });
    });
}
