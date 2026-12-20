//! Щелчок, обновление и завершение той же строки между опросами Monitor.
use super::*;

pub(super) fn check(
    v: &mut View,
    data: &Snapshot,
    dir: &std::path::Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(event) = data.activity.first() else {
        return Ok(());
    };
    let ui = v.ui.clone_strong();
    let d = ui.global::<D>();
    let monitor = |v: &mut View, input: &Snapshot| {
        v.receive(Reply {
            op: Command::Monitor,
            snapshot: input.clone(),
            index: None,
        });
    };
    let mut sample = Snapshot {
        activity: (1..=8)
            .map(|id| {
                let mut row = event.clone();
                row.id = id;
                row.host = format!("node-{id}.test");
                row.ms = 11_000;
                row.stage = "pending".into();
                row
            })
            .collect(),
        outcomes: vec![],
        path_checks: vec![],
        ..data.clone()
    };
    v.navigate(1);
    monitor(v, &sample);
    assert_eq!(d.get_live_lines().row_count(), 6);
    assert_eq!(d.get_live_range(), "1–6 из 8");
    assert!(d.get_live_first() && !d.get_live_last());
    assert!(v.copy_text().contains("node-8.test"));
    v.action("live-next");
    assert_eq!(d.get_live_range(), "7–8 из 8");
    assert!(!d.get_live_first() && d.get_live_last());
    v.action("live-prev");
    let line = |i| d.get_live_lines().row_data(i).unwrap();
    let id = line(5).data.id;
    v.action(&id);
    assert!(line(5).data.opened);
    assert!(line(6).data.depth > 0);
    snapshot(v, dir, "live-open")?;

    v.action("freeze");
    sample.activity.reverse();
    let mut selected = sample.activity.remove(2);
    selected.at += 1;
    selected.ms = 64_500;
    selected.acked = true;
    sample.activity.push(selected.clone());
    monitor(v, &sample);
    assert_eq!(line(5).elapsed, "0:11");
    v.action("freeze");
    assert_eq!(line(5).elapsed, "1:04");
    assert_eq!(line(5).data.id, id);
    assert_eq!(line(5).phase, "Получен ACK");
    assert!(line(5).data.opened);

    sample.activity.pop();
    selected.stage = "protocol".into();
    sample.outcomes.push(selected);
    monitor(v, &sample);
    assert_eq!(line(5).phase, "Ответ протокола");
    assert!(line(5).data.opened);
    sample.outcomes.clear();
    monitor(v, &sample);
    assert_eq!(line(5).phase, "Из прошлого снимка");
    assert!(v.copy_text().contains("node-6.test"));
    assert!(v.key(KeyCode::Escape, false));
    assert_eq!(d.get_live_range(), "1–6 из 7");
    assert!(!v.copy_text().contains("node-6.test"));
    v.action("live-next");
    d.set_query("NODE-4".into());
    v.render();
    assert_eq!(d.get_live_range(), "1 из 1");
    assert_eq!(line(0).data.label, "node-4.test");
    assert!(!v.copy_text().contains("node-8.test"));
    v.action(&line(0).data.id);
    v.action(&line(0).data.id);
    assert_eq!(d.get_live_lines().row_count(), 1);
    assert!(!line(0).data.opened);

    monitor(v, data);
    v.navigate(1);
    Ok(())
}
