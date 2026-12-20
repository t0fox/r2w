use super::{win::*, *};
use std::{
    collections::HashSet,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
const BASE: &[u8] = include_bytes!(env!("R2W_BASE"));
const HASH: &str = env!("R2W_BASE_HASH");
type Frame = [u32; 10];
type Report = ([u64; 20], Vec<Frame>);
struct Logger {
    tx: mpsc::Sender<Vec<u8>>,
    dir: PathBuf,
    id: String,
}
impl Logger {
    fn record(&self, build: &str, phase: &str, pass: u32, metrics: &[i64]) {
        let mut data=serde_json::to_vec(&serde_json::json!({"session":self.id,"build":build,"phase":phase,"pass":pass,"metrics":metrics})).unwrap();
        if data.len() > 1500 {
            return;
        }
        let _ = self.tx.send(data.clone());
        data.push(b'\n');
        if let Ok(mut f) = OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.dir.join("report.jsonl"))
        {
            let _ = f.write_all(&data);
        }
    }
    fn trace(&self, hash: &str, pass: u32, rows: &[Frame]) {
        let mut chosen: Vec<&Frame> = Vec::new();
        // Include connection opens, errors and both directions across service classes.
        for group in [1, 3, 4, 6, 5, 2] {
            let mut part: Vec<_> = rows.iter().filter(|x| x[2] == group).collect();
            part.sort_by_key(|r| (r[5] & 0x104 == 0, r[0]));
            chosen.extend(part.into_iter().take(30))
        }
        chosen.sort_by_key(|r| r[0]);
        for (i, c) in chosen.chunks(10).enumerate() {
            let v: Vec<_> = c.iter().flat_map(|x| x.iter().map(|&z| z as i64)).collect();
            self.record(hash, "trace", pass * 100 + i as u32, &v);
        }
    }
}
fn load(dir: &Path) -> Option<Report> {
    let data = fs::File::open(dir.join("R2W.data/field.json")).ok()?;
    if data.metadata().ok()?.len() > 98304 {
        return None;
    }
    let report: Report = serde_json::from_reader(data).ok()?;
    if report.1.len() > 512 {
        return None;
    }
    Some(report)
}
fn launch(dir: &Path, bytes: &[u8], hash: &str) -> io::Result<(ChildJob, fs::File)> {
    validate(bytes, hash)?;
    if conflict()? {
        return Err(io::Error::other(
            "Закройте другую копию R2W и остановите её обработку.",
        ));
    }
    fs::create_dir(dir)?;
    let path = dir.join("R2W.exe");
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    let mut lock = OpenOptions::new().read(true).share_mode(1).open(&path)?;
    if lock.metadata()?.len() != bytes.len() as u64 {
        return Err(io::Error::other("Изменился размер файла"));
    }
    let mut buffer = [0; 16384];
    for block in bytes.chunks(buffer.len()) {
        lock.read_exact(&mut buffer[..block.len()])?;
        if block != &buffer[..block.len()] {
            return Err(io::Error::other("Файл изменён"));
        }
    }
    let mut cmd = Command::new(path);
    cmd.current_dir(dir)
        .env("R2W_FIELD_METRICS", "1")
        .arg("--enable");
    Ok((ChildJob::start(cmd)?, lock))
}
fn trial(log: &Logger, hash: &str, bytes: &[u8], index: usize) -> io::Result<[usize; 3]> {
    let dir = log.dir.join(format!("test-{index}"));
    println!(
        "\nСборка {} · подтвердите запуск движка R2W в Windows.",
        &hash[..12]
    );
    let (mut job, lock) = launch(&dir, bytes, hash)?;
    let result = (|| {
        let wait = Instant::now();
        while wait.elapsed() < Duration::from_secs(75) && job.alive() && load(&dir).is_none() {
            thread::sleep(Duration::from_millis(400));
        }
        if !job.alive() || load(&dir).is_none() {
            return Err(io::Error::other(
                "Нет подтверждения включённой обработки. Проверьте UAC и окно R2W.",
            ));
        }
        println!("Обработка включена. Можно войти в голосовой канал Discord для проверки UDP.");
        let mut results = Vec::new();
        let mut seen = HashSet::new();
        for i in 1..=3 {
            println!("\nПроверка {i} из 3. Оставьте Edge открытым.");
            let mut metrics = probe::measure(&log.dir);
            if !job.alive() {
                return Err(io::Error::other("R2W закрыт"));
            }
            let (stats, events) =
                load(&dir).ok_or_else(|| io::Error::other("Счётчики недоступны"))?;
            let age = fs::metadata(dir.join("R2W.data/field.json"))?
                .modified()?
                .elapsed()
                .unwrap_or_default();
            if age > Duration::from_secs(22) {
                return Err(io::Error::other("Данные движка устарели"));
            }
            metrics.extend(stats.map(|x| x.min(u32::MAX as u64) as i64));
            let rows: Vec<_> = events.into_iter().filter(|x| seen.insert(*x)).collect();
            metrics.push(rows.len() as i64);
            log.record(hash, "probe", i, &metrics);
            log.trace(hash, i, &rows);
            println!(
                "Пакетов в новой выборке {}. Голос UDP, запросов {} / ответов {}.",
                rows.len(),
                stats[14],
                stats[15]
            );
            results.push(metrics);
        }
        let scores = scoring(&results);
        println!(
            "Три автоматические проверки завершены. Теперь 3 минуты для ручной проверки Discord и YouTube. Сборка {}.",
            &hash[..12]
        );
        for i in 4..=9 {
            for _ in 0..30 {
                if !job.alive() {
                    return Ok(scores);
                }
                thread::sleep(Duration::from_secs(1));
            }
            if let Some((stats, events)) = load(&dir) {
                let rows: Vec<_> = events.into_iter().filter(|x| seen.insert(*x)).collect();
                let mut sample = vec![-1; 43];
                sample.extend(stats.map(|x| x.min(u32::MAX as u64) as i64));
                sample.push(rows.len() as i64);
                log.record(hash, "probe", i, &sample);
                log.trace(hash, i, &rows);
                println!(
                    "Ручной тест • ещё {} с • пакетов в выборке {} • UDP {}/{}",
                    (9 - i) * 30,
                    rows.len(),
                    stats[14],
                    stats[15]
                );
            }
        }
        Ok(scores)
    })();
    job.shutdown();
    drop(job);
    drop(lock);
    for _ in 0..30 {
        if !conflict()? {
            break;
        }
        thread::sleep(Duration::from_millis(500))
    }
    let _ = fs::remove_file(dir.join("R2W.exe"));
    // This newly-created private session has its own disposable learned catalog.
    let _ = fs::remove_file(dir.join("R2W.data/state.json"));
    result
}
fn loop_tests(log: &Logger) -> io::Result<()> {
    validate(BASE, HASH)?;
    let begin = Instant::now();
    log.record(HASH, "begin", 0, &[1]);
    println!("Контрольный замер без тестового движка. Откроется отдельное окно Edge.");
    let control = probe::measure(&log.dir);
    log.record(HASH, "control", 0, &control);
    let base = trial(log, HASH, BASE, 0).inspect_err(|_| log.record(HASH, "failure", 0, &[1]))?;
    println!(
        "Исходная сборка · успешных попыток из трёх: шлюз {}, видео {}, API {}.",
        base[0], base[1], base[2]
    );
    println!(
        "Замеры завершены. Тестовый движок остановлен. Жду новых сборок до конца сеанса. Закрыть окно можно в любой момент."
    );
    let mut tested = HashSet::from([HASH.to_owned()]);
    let mut retries = 0;
    while begin.elapsed() < Duration::from_secs(3 * 3600) && tested.len() < 4 {
        match net::available() {
            Ok(Some((commit, digest))) if !tested.contains(&digest) => {
                println!("Проверяю сборку {}…", &digest[..12]);
                match net::obtain(&commit, &digest) {
                    Ok(bytes) => {
                        tested.insert(digest.clone());
                        if !consent(&format!(
                            "Получена тестовая сборка R2W с GitHub t0fox/r2w.\nSHA-256: {digest}\n\nПроверить её в трёх прогонах? Обычная версия останется без изменений."
                        )) {
                            break;
                        }
                        let scores = trial(log, &digest, &bytes, tested.len() - 1);
                        match scores {
                            Ok(s) if !regression(&base, &s) => println!(
                                "Прогоны завершены. Успехов из трёх: шлюз {}, видео {}, API {}.",
                                s[0], s[1], s[2]
                            ),
                            Ok(_) => {
                                log.record(&digest, "rollback", 0, &[1]);
                                println!(
                                    "Регрессия. Сборка отключена и исключена до конца сеанса."
                                );
                            }
                            Err(e) => {
                                log.record(&digest, "failure", 0, &[2]);
                                println!("Сборка остановлена: {e}");
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        println!("Не удалось получить подтверждённый файл: {e}");
                        retries += 1;
                        if retries >= 8 {
                            break;
                        }
                    }
                }
            }
            Err(e) => println!("Канал обновлений недоступен: {e}"),
            _ => {}
        }
        thread::sleep(Duration::from_secs(60));
    }
    log.record(HASH, "end", 0, &[]);
    Ok(())
}
pub fn self_test() -> io::Result<()> {
    validate(BASE, HASH)?;
    let p = std::env::temp_dir().join(format!("R2W-field-test-{}", random_id()?));
    fs::create_dir(&p)?;
    let (tx, rx) = mpsc::channel();
    let log = Logger {
        tx,
        dir: p.clone(),
        id: random_id()?,
    };
    log.trace(HASH, 1, &[[u32::MAX, 25, 1, 6, 0, 4, 0, 2, 2, 65]]);
    assert!(rx.try_recv().unwrap().len() < 1500);
    fs::remove_dir_all(&p)?;
    println!("R2W Field offline self-test OK");
    Ok(())
}
pub fn run() -> io::Result<()> {
    println!("R2W  /  Проверка Discord и YouTube  •  Windows x64");
    if !consent(
        "Запустить тест на этом компьютере?\n\nКлиент откроет Edge с чистым профилем и локальным портом DevTools для проверки проигрывателя, проверит видео YouTube и Discord Gateway, запустит переносной R2W с WinDivert и проверит обновления из t0fox/r2w. Во время замеров обработка затронет сеть всего ПК.\n\nВладельцу проекта через r2w-field-lab-t0fox.generousgleam8.chatgpt.site уйдут коды, время, счётчики и выборка метаданных пакетов Discord и YouTube (направление, время, размер, TTL, флаги, относительные SEQ/ACK). В отчёте нет IP, имён сайтов и содержимого пакетов. Хостинг видит IP подключения.\n\nПосле автотеста — 3 минуты для ручной проверки. До 3 часов, не более 3 новых сборок, каждую можно отклонить. Выход — закрыть консоль. Продолжить?",
    ) {
        return Ok(());
    }
    while conflict()? {
        if !consent(
            "Уже работает R2W. Выберите «Отключить и выйти» в трее или «Остановить службу и выйти» в установленной версии. Тест сам не завершает чужие процессы.\n\nПовторить проверку?",
        ) {
            return Ok(());
        }
    }
    let id = random_id()?;
    let dir = std::env::temp_dir().join(format!("R2W-Field-{id}"));
    fs::create_dir(&dir)?;
    println!("Сеанс {id}  ·  локальный отчёт {}", dir.display());
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    let uploader = thread::spawn(move || {
        let mut lost = 0;
        for body in rx {
            let mut sent = false;
            for _ in 0..2 {
                match net::send(&body) {
                    Ok(()) => {
                        sent = true;
                        break;
                    }
                    Err(e) => {
                        if lost == 0 {
                            println!("Ошибка передачи: {e}")
                        }
                    }
                }
            }
            if !sent {
                lost += 1
            } else if !body.windows(7).any(|s| s == br#""trace""#) {
                println!("Приёмник подтвердил запись.")
            }
        }
        lost
    });
    let log = Logger { tx, id, dir };
    let res = loop_tests(&log);
    drop(log);
    if let Ok(lost) = uploader.join()
        && lost > 0
    {
        println!("Не передано записей: {lost}. Проверьте локальный отчёт.")
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn packaged_engine() {
        if std::env::var("R2W_FIELD_VM").as_deref() != Ok("1")
            || option_env!("FIELD_WRITE_KEY") != Some("CI-NOT-A-CREDENTIAL")
        {
            return;
        }
        let dir = std::env::temp_dir().join(format!("R2W-VM-{}", random_id().unwrap()));
        let (mut child, lock) = launch(&dir, BASE, HASH).unwrap();
        for _ in 0..100 {
            if load(&dir).is_some() || !child.alive() {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        let (stats, _) = load(&dir).expect("no enabled engine counters");
        println!("WinDivert started with {} observations", stats[0]);
        let _ = Command::new("curl.exe")
            .args([
                "-q",
                "--silent",
                "--max-time",
                "6",
                "-o",
                "NUL",
                "https://discord.com/api/v10/gateway",
            ])
            .status();
        thread::sleep(Duration::from_secs(3));
        let (after, rows) = load(&dir).unwrap();
        println!(
            "Observed {} packets, {} scoped events",
            after[0],
            rows.len()
        );
        child.shutdown();
        assert!(!child.alive(), "normal shutdown timed out");
        assert_eq!(child.child_status(), Some(0));
        drop(child);
        drop(lock);
        assert!(after[0] > 0);
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn windows_fixture() {
        if option_env!("FIELD_WRITE_KEY") != Some("CI-NOT-A-CREDENTIAL") {
            return;
        }
        self_test().unwrap();
        let tmp = std::env::temp_dir().join(random_id().unwrap());
        fs::create_dir(&tmp).unwrap();
        let report = probe::measure(&tmp);
        println!("Browser and connection results: {report:?}");
        assert_eq!(report.len(), 43);
        assert!(report[0] >= 0, "Expected a local browser response");
        assert!(report[8] >= 0, "Expected Windows curl");
        assert!(
            report[5] >= 8000 || report[2] >= 10,
            "No watch-page fallback"
        );
        let outcome = net::available().unwrap_err().to_string();
        println!("Receiver rejection test: {outcome}");
        assert!(outcome.contains("403"));
        let _ = fs::remove_dir_all(tmp);
    }
}
