//! На тестовом канале не меняем настройки службы или переносной сессии.
use super::*;

const DRAFT: &str = "# Только для этого сайта\nExample.org [TCP:flags:PA]-fragment{tcp:32:True}-|";

pub(super) fn capture(
    v: &mut View,
    dir: &std::path::Path,
    mode: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    v.action("geneva");
    let ui = v.ui.clone_strong();
    let d = ui.global::<D>();
    assert!(d.get_geneva_open() && !d.get_geneva_dirty());
    d.set_geneva_text(DRAFT.into());
    v.action("geneva-check");
    assert!(d.get_geneva_dirty() && d.get_geneva_notice().contains("Синтаксис"));
    snapshot(v, dir, &format!("geneva-{mode}"))?;
    d.set_geneva_text(d.get_geneva_saved());
    d.set_geneva_notice("".into());
    v.action("geneva");
    Ok(())
}

pub(super) fn check(v: &mut View, rx: &mpsc::Receiver<Job>) {
    let with_bom = format!("\u{feff}{}\r\n", DRAFT.replace('\n', "\r\n"));
    let imported = view::geneva::append("# Файл".into(), with_bom.as_bytes()).unwrap();
    assert_eq!(imported, format!("# Файл\n{DRAFT}\n"));
    assert!(view::geneva::append(imported, DRAFT.as_bytes()).is_err());
    assert!(view::geneva::append(String::new(), &[0xff][..]).is_err());
    let too_large = vec![b' '; engine::GenevaRules::MAX_BYTES + 1];
    assert!(view::geneva::append(String::new(), too_large.as_slice()).is_err());
    let ui = v.ui.clone_strong();
    let d = ui.global::<D>();
    let next = || match rx.try_recv().unwrap() {
        Job::Query(op) => op,
        _ => panic!("Нужна команда редактора"),
    };
    let reply = |v: &mut View, op: Command, text: Option<&str>, rejected: &str, disk: &str| {
        let snapshot = Snapshot {
            geneva: text.map(str::to_owned),
            geneva_error: rejected.to_owned(),
            error: disk.to_owned(),
            ..Default::default()
        };
        v.waiting = false;
        v.receive(Reply {
            index: (!op.partial()).then(|| screen::Index::new(&snapshot)),
            snapshot,
            op,
        });
    };
    v.navigate(9);
    assert_eq!(next(), Command::Overview);
    reply(v, Command::Overview, None, "", "");
    reply(v, Command::Status, None, "", "");
    assert!(!d.get_geneva_available());
    reply(v, Command::Status, Some(""), "", "");
    v.action("geneva");
    assert!(d.get_geneva_available() && d.get_geneva_open());
    for invalid in [
        "# правило\nневерно".to_owned(),
        "x".repeat(engine::GenevaRules::MAX_BYTES + 1),
    ] {
        d.set_geneva_text(invalid.into());
        v.action("geneva-save");
        assert!(!d.get_geneva_error().is_empty() && d.get_dialog().is_empty());
    }
    d.set_geneva_text(DRAFT.into());
    v.action("geneva-save");
    assert_eq!(d.get_confirm(), "Сохранить");
    v.dismiss();
    assert!(rx.try_recv().is_err());
    let saved = engine::GenevaRules::parse(DRAFT.into()).unwrap();
    let save = Command::Geneva {
        previous: String::new(),
        text: saved.text().to_owned(),
    };
    v.action("geneva-save");
    v.apply();
    assert_eq!(next(), save);
    v.waiting = false;
    v.failure(io::Error::other("Ошибка записи"), false);
    assert_eq!(next(), Command::Status);
    reply(v, Command::Status, Some(""), "", "");
    assert!(d.get_geneva_dirty() && d.get_geneva_text() == DRAFT);

    v.action("geneva-save");
    v.apply();
    assert_eq!(next(), save);
    reply(v, save.clone(), Some(saved.text()), "Список изменился", "");
    assert!(d.get_geneva_conflict() && d.get_geneva_text() == DRAFT);
    reply(v, Command::Overview, None, "", "");
    assert!(d.get_geneva_available() && d.get_geneva_dirty());
    v.action("geneva-reload");
    assert_eq!(d.get_confirm(), "Перечитать");
    v.apply();
    assert_eq!(next(), Command::Status);
    assert!(d.get_geneva_loading() && d.get_geneva_dirty());
    reply(v, Command::Status, Some(saved.text()), "", "");
    assert!(!d.get_geneva_dirty() && !d.get_geneva_loading() && !d.get_geneva_conflict());
    assert_eq!(d.get_geneva_text(), saved.text());

    v.action("geneva-remove");
    assert_eq!(d.get_confirm(), "Удалить все");
    v.apply();
    let remove = next();
    assert_eq!(
        remove,
        Command::Geneva {
            previous: saved.text().into(),
            text: String::new()
        }
    );
    reply(v, remove, Some(""), "", "");
    assert!(d.get_geneva_text().is_empty() && d.get_geneva_error().is_empty());
    d.set_geneva_text(DRAFT.into());
    v.action("geneva-save");
    v.apply();
    assert_eq!(next(), save);
    reply(v, save, Some(saved.text()), "", "Не сохранено на диске");
    assert!(!d.get_geneva_dirty() && d.get_geneva_saved() == saved.text());
    assert_eq!(d.get_geneva_error(), "Не сохранено на диске");
}
