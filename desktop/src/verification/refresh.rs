//! Проверка обмена панели с очередью на записях. У ответов Overview нет
//! каталога и полной истории, как у ответов запущенной службы.
use super::*;
use std::sync::mpsc::Receiver;

// ListView оценивает высоту невидимых строк. Поэтому проверяем положение
// выделенной строки на отрисованном кадре, а не только смещение ползунка.
fn highlight(v: &View) -> Result<Option<usize>, slint::PlatformError> {
    let shot = v.ui.window().take_snapshot()?;
    let width = shot.width() as usize;
    let color = v.ui.global::<D>().get_hover();
    let rgb = (color.red(), color.green(), color.blue());
    Ok(shot.as_slice().chunks_exact(width).position(|line| {
        let part = &line[width * 5 / 8..width * 15 / 16];
        part.iter().filter(|p| (p.r, p.g, p.b) == rgb).count() * 4 > part.len() * 3
    }))
}

fn drain(v: &mut View, rx: &Receiver<Job>, state: &Snapshot) -> Vec<Command> {
    let mut sent = Vec::new();
    while let Ok(job) = rx.try_recv() {
        let Job::Query(op) = job else { continue };
        assert!(op.query() && sent.len() < 4);
        sent.push(op.clone());
        let mut snapshot = state.clone();
        let index = if op.partial() {
            snapshot.catalog.clear();
            snapshot.boxes.clear();
            snapshot.domain_state = Default::default();
            snapshot.experience.clear();
            snapshot.prior_plans.clear();
            snapshot.exclusions = None;
            snapshot.geneva = None;
            if op != Command::Monitor {
                snapshot.outcomes.truncate(1);
            }
            None
        } else {
            Some(screen::Index::new(&snapshot))
        };
        v.waiting = false;
        v.receive(Reply {
            op,
            snapshot,
            index,
        });
    }
    sent
}

pub(super) fn run(
    mut v: View,
    rx: Receiver<Job>,
    dir: PathBuf,
    mut state: Snapshot,
) -> Result<(), Box<dyn std::error::Error>> {
    if state.catalog.len() < 40 || state.outcomes.len() < 2 {
        return Err("Для проверки нужен каталог и история замеров".into());
    }
    v.ui.window().set_size(slint::LogicalSize::new(1280., 832.));
    v.navigate(2);
    let initial = drain(&mut v, &rx, &state);
    v.action("tab:2");
    let card =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .find(|r| r.box_row)
            .ok_or("Нет коробки")?;
    v.action(&card.id);
    let d = v.ui.global::<D>();
    let chosen = d.get_targets().row_data(8).ok_or("Нужна большая коробка")?;
    d.set_proof_key(chosen.id.clone());
    let _ = v.ui.window().take_snapshot()?;
    d.set_target_scroll(-520.);
    snapshot(&v, &dir, "before")?;
    let top = highlight(&v)?;
    let i = chosen.index as usize;
    state.catalog[i].report.confirmations = 872;
    state.catalog[i].report.recheck_since = None;
    state.catalog[i].at = state.catalog.iter().map(|b| b.at).max().unwrap() + 1;
    state.catalog.reverse();
    state.catalog_revision = "повтор".into();
    v.request(v.query());
    let refresh = drain(&mut v, &rx, &state);
    snapshot(&v, &dir, "after")?;
    let d = v.ui.global::<D>();
    let after = d
        .get_targets()
        .iter()
        .find(|r| r.id == chosen.id)
        .ok_or("Потеряна цель")?;
    let shown = (
        after.wins.to_string(),
        after.index,
        after.rechecking,
        d.get_proof_key() == chosen.id,
        d.get_dirty(),
    );
    let scrolled = highlight(&v)?;
    let held = d
        .get_target_lines()
        .row_data(8)
        .is_some_and(|r| r.id == chosen.id);
    v.request(v.query());
    let repeat = drain(&mut v, &rx, &state);
    v.action("back");
    v.action(&card.id);
    let reopened =
        v.ui.global::<D>()
            .get_targets()
            .row_data(0)
            .is_some_and(|r| r.id == chosen.id);
    v.action("back");
    v.action("tab:5");
    state.outcomes[0].host = "recent.example.org".into();
    v.request(v.query());
    let history = drain(&mut v, &rx, &state);
    let recent =
        v.ui.global::<D>()
            .get_rows()
            .iter()
            .any(|r| r.label.contains("recent.example.org"));

    // Уведомления об изменениях на других страницах не должны выкачивать
    // большой каталог. Считаем полные запросы в очереди рабочего потока.
    let mut hidden = Vec::new();
    for page in [3, 4, 5, 6, 7, 8, 9] {
        v.navigate(page);
        let mut count = 0;
        for revision in 0..3 {
            state.catalog_revision = format!("{page}-{revision}");
            v.request(v.query());
            count += drain(&mut v, &rx, &state)
                .iter()
                .filter(|op| **op == Command::Status)
                .count();
        }
        hidden.push(count);
    }
    v.navigate(2);
    let restored = drain(&mut v, &rx, &state);
    v.action("exclusions");
    let d = v.ui.global::<D>();
    d.set_exclusions_text("192.0.2.19".into());
    d.set_exclusions_dirty(true);
    state.catalog_revision = "изменение".into();
    v.request(v.query());
    let edit = drain(&mut v, &rx, &state);
    let d = v.ui.global::<D>();
    let draft = d.get_exclusions_dirty() && d.get_exclusions_text() == "192.0.2.19";
    v.action("exclusions");
    v.navigate(7);
    state.network = "другая сеть".into();
    state.network_epoch = "новый контекст".into();
    let changed = drain(&mut v, &rx, &state);
    v.navigate(2);
    let returned = drain(&mut v, &rx, &state);

    // После перехода с экрана без каталога Ctrl+K должен запросить одну
    // новую ревизию и сохранить команду по её адресу, а не номеру строки.
    v.navigate(7);
    state.catalog_revision = "поиск".into();
    drain(&mut v, &rx, &state);
    v.action("palette");
    v.ui.global::<D>().set_search("node".into());
    v.commands();
    v.key(KeyCode::ArrowDown, false);
    let d = v.ui.global::<D>();
    let old = d.get_commands().row_data(d.get_choice() as usize).unwrap();
    state.catalog.swap(1, 3);
    let palette = drain(&mut v, &rx, &state);
    let d = v.ui.global::<D>();
    let kept = d
        .get_commands()
        .row_data(d.get_choice() as usize)
        .is_some_and(|r| r.id == old.id);
    let position = d.get_choice();
    v.dismiss();

    // Во время запроса пользователь успел перейти в другую вкладку.
    // Решение о загрузке принимаем для той страницы, которая видна при ответе.
    v.navigate(2);
    v.navigate(7);
    state.catalog_revision = "уход".into();
    let away = drain(&mut v, &rx, &state);
    v.request(v.query());
    v.navigate(2);
    v.navigate(2);
    let back = drain(&mut v, &rx, &state);
    geneva::check(&mut v, &rx);

    serde_json::to_writer_pretty(
        std::fs::File::create_new(dir.join("refresh.json"))?,
        &serde_json::json!({"initial":initial,"refresh":refresh,"repeat":repeat,"shown":shown,"highlight":[top,scrolled],
            "history":history,"recent":recent,"hidden":hidden,"restored":restored,"edit":edit,"draft":draft,
            "changed":changed,"returned":returned,"held":held,"reopened":reopened,
            "palette":palette,"kept":kept,"position":position,"away":away,"back":back}),
    )?;
    v.ui.hide()?;
    Ok(())
}
