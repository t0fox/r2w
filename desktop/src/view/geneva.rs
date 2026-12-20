//! Черновик ручных правил хранится только до закрытия панели.
//! Исходный текст отправляем с правкой, чтобы обнаружить изменения в другой панели.
use super::*;

// Проверяем общую длину и повторы имён до подмены черновика.
// Нормализованный список без комментариев появится только после сохранения.
pub(crate) fn append(mut text: String, input: impl io::Read) -> io::Result<String> {
    use io::Read;
    let mut more = String::new();
    input
        .take(engine::GenevaRules::MAX_BYTES as u64 + 1)
        .read_to_string(&mut more)?;
    if more.len() > engine::GenevaRules::MAX_BYTES {
        return Err(io::Error::other("Файл больше 16 КиБ"));
    }
    let more = more.trim_start_matches('\u{feff}');
    if !more.is_empty() && !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(&more.replace("\r\n", "\n"));
    engine::GenevaRules::parse(text.clone())?;
    Ok(text)
}

impl View {
    pub(super) fn receive_geneva(&mut self, op: &Command) {
        let d = self.ui.global::<D>();
        let reload = d.get_geneva_loading() && *op == Command::Status;
        if reload {
            d.set_geneva_loading(false);
        }
        let Some(text) = self.snapshot.geneva.as_deref() else {
            // Старая служба не умеет записывать правила.
            d.set_geneva_available(false);
            return;
        };
        d.set_geneva_available(true);
        let changed = d.get_geneva_saved().as_str() != text;
        let saved = matches!(op, Command::Geneva { .. });
        if saved && !self.snapshot.geneva_error.is_empty() {
            d.set_geneva_conflict(changed);
            d.set_geneva_error(self.snapshot.geneva_error.as_str().into());
            self.toast(self.snapshot.geneva_error.clone());
            return;
        }
        if !saved && !reload && d.get_geneva_dirty() {
            d.set_geneva_conflict(changed);
            return;
        }
        if saved || reload || changed {
            let text: slint::SharedString = text.into();
            d.set_geneva_saved(text.clone());
            d.set_geneva_text(text);
            d.set_geneva_conflict(false);
            d.set_geneva_error("".into());
            d.set_geneva_notice("".into());
        }
        if saved {
            // В переносном режиме движок мог уже принять правила, даже если
            // последующая запись на диск завершилась ошибкой.
            let error = &self.snapshot.error;
            if !error.is_empty() {
                d.set_geneva_error(error.as_str().into());
                self.toast(error.clone());
            } else {
                let note = if text.is_empty() {
                    "Правила Geneva удалены"
                } else {
                    "Правила Geneva сохранены"
                };
                d.set_geneva_notice(note.into());
                self.toast(note);
            }
        }
    }

    pub(super) fn reload_geneva(&mut self) {
        if self.pending != 0 || self.waiting {
            self.toast("Дождитесь обновления данных");
            return;
        }
        self.ui.global::<D>().set_geneva_loading(true);
        self.request(Command::Status);
    }

    pub(super) fn edit_geneva(&mut self, cmd: &str) {
        let d = self.ui.global::<D>();
        if d.get_page() != 9 || !d.get_geneva_available() || !self.dialog.is_empty() {
            return;
        }
        if cmd == "geneva" {
            d.set_geneva_open(!d.get_geneva_open());
            return;
        }
        if !self.ready
            || self.pending != 0
            || d.get_geneva_loading()
            || !d.get_geneva_open()
            || d.get_file_pending()
        {
            return;
        }
        if cmd == "geneva-import" {
            exclusion_files::import_geneva(&self.ui);
            return;
        }
        if cmd == "geneva-reload" {
            if !d.get_geneva_dirty() {
                self.reload_geneva();
                return;
            }
            self.dialog = cmd.to_owned();
            d.set_dialog("Перечитать правила Geneva?".into());
            d.set_dialog_note("Несохранённые правки будут потеряны.".into());
            d.set_confirm("Перечитать".into());
            return;
        }
        let remove = cmd == "geneva-remove";
        if remove && (d.get_geneva_dirty() || d.get_geneva_saved().is_empty()) {
            return;
        }
        let input = if remove {
            String::new()
        } else {
            d.get_geneva_text().to_string()
        };
        d.set_geneva_notice("".into());
        d.set_geneva_error("".into());
        let rules = match engine::GenevaRules::parse(input) {
            Ok(rules) => rules,
            Err(error) => {
                d.set_geneva_error(error.to_string().into());
                return;
            }
        };
        if cmd == "geneva-check" {
            let count = rules.text().lines().count();
            let note = if rules.blank() {
                "Список пуст. При сохранении ручные правила отключатся.".to_owned()
            } else if rules.text() == d.get_geneva_saved().as_str() {
                format!("Синтаксис проверен · правил {count}. Список не изменился.")
            } else {
                format!("Синтаксис проверен · правил {count}. Для применения нажмите «Сохранить».")
            };
            d.set_geneva_notice(note.into());
            return;
        }
        if d.get_geneva_conflict() {
            return;
        }
        let previous = d.get_geneva_saved().to_string();
        if rules.text() == previous {
            d.set_geneva_notice("Список правил не изменился.".into());
            return;
        }
        self.geneva_edit = Some(Command::Geneva {
            previous,
            text: rules.text().to_owned(),
        });
        self.dialog = "geneva-save".to_owned();
        if rules.blank() {
            d.set_dialog("Удалить все правила Geneva?".into());
            d.set_dialog_note("Для этих сайтов снова будет действовать автоматический подбор. Исключения сохранятся. Активная обработка перезапустится.".into());
            d.set_confirm("Удалить все".into());
        } else {
            d.set_dialog("Сохранить правила Geneva?".into());
            d.set_dialog_note(format!(
                "Правил в новом списке — {}. Для указанных имён они заменят автоматический подбор. Исключения сохранят приоритет. Активная обработка перезапустится.",
                rules.text().lines().count()
            ).into());
            d.set_confirm("Сохранить".into());
        }
    }
}
