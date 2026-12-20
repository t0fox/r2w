use sha2::{Digest, Sha256};
use std::io;
#[cfg(windows)]
mod net;
#[cfg(windows)]
mod probe;
#[cfg(windows)]
mod session;
#[cfg(windows)]
mod watch;
#[cfg(windows)]
mod win;
fn random_id() -> io::Result<String> {
    let mut id = [0; 12];
    getrandom::fill(&mut id).map_err(|_| io::Error::other("RNG"))?;
    Ok(id.iter().map(|b| format!("{b:02x}")).collect())
}
fn sha(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
fn validate(data: &[u8], expected: &str) -> io::Result<()> {
    if !(1024 * 1024..=40 * 1024 * 1024).contains(&data.len())
        || !data.starts_with(b"MZ")
        || sha(data) != expected
    {
        return Err(io::Error::other(
            "Отклонён неизвестный файл или неверная контрольная сумма",
        ));
    }
    Ok(())
}
fn parse(s: &str) -> io::Result<Option<(String, String)>> {
    if s.is_empty() {
        return Ok(None);
    }
    let hex = |v: &str, n: usize| {
        v.len() == n
            && v.bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
    };
    if let Some((id, digest)) = s.split_once(':')
        && hex(id, 40)
        && hex(digest, 64)
    {
        return Ok(Some((id.into(), digest.into())));
    }
    Err(io::Error::other("Некорректная версия"))
}
fn parse_result(s: &str) -> Option<[i64; 8]> {
    let v: [i64; 8] = s
        .split('/')
        .map(str::parse)
        .collect::<Result<Vec<i64>, _>>()
        .ok()?
        .try_into()
        .ok()?;
    v.iter()
        .zip([3, 60000, 2, 999, 60000, 60000, 200, 1000])
        .all(|(&x, n)| (0..=n).contains(&x))
        .then_some(v)
}
fn scoring(rows: &[Vec<i64>]) -> [usize; 3] {
    let mut scores = [0; 3];
    for v in rows {
        if v.len() >= 43 {
            scores[0] += usize::from(v[0] == 2);
            scores[1] += usize::from(v[5] >= 8000);
            scores[2] += usize::from(v[15] == 0 && v[16] == 200 || v[22] == 0 && v[23] == 200)
        }
    }
    scores
}
fn regression(base: &[usize; 3], trial: &[usize; 3]) -> bool {
    base.iter().zip(trial).any(|(&a, &b)| a >= 2 && b < 2)
}
#[cfg(windows)]
fn main() {
    if std::env::args().nth(1).as_deref() == Some("--self-test") {
        session::self_test().unwrap();
        return;
    }
    if let Err(e) = session::run() {
        eprintln!("\nТест остановлен. {e}");
    }
    println!("\nНажмите Enter, чтобы закрыть окно.");
    let _ = io::stdin().read_line(&mut String::new());
}
#[cfg(not(windows))]
fn main() {}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_command_or_url() {
        for v in [
            "https://bad",
            "../x:1",
            "cmd",
            "abc:123",
            &format!("{}:{}", "z".repeat(40), "1".repeat(64)),
        ] {
            assert!(parse(v).is_err())
        }
        assert!(parse("").unwrap().is_none());
        assert!(
            parse(&format!("{}:{}", "f".repeat(40), "1".repeat(64)))
                .unwrap()
                .is_some()
        );
    }
    #[test]
    fn integrity() {
        let mut p = vec![0; 1024 * 1024];
        p[0..2].copy_from_slice(b"MZ");
        let hash = sha(&p);
        validate(&p, &hash).unwrap();
        p[6000] = 3;
        assert!(validate(&p, &hash).is_err());
        assert_ne!(random_id().unwrap(), random_id().unwrap());
    }
    #[test]
    fn limits() {
        assert!(parse_result("2/100/2/0/1/9000/1/501").is_some());
        for s in ["2/10/2/0/3/9000/1/1010", "x", "2/0/0/0/0/0/0/-1"] {
            assert!(parse_result(s).is_none())
        }
    }
    #[test]
    fn application_evidence() {
        let mut v = vec![0; 43];
        v[16] = 200;
        assert_eq!(scoring(&[v.clone()]), [0, 0, 1]);
        v[0] = 2;
        v[5] = 8000;
        assert_eq!(scoring(&[v.clone(), v]), [2, 2, 2]);
        assert!(regression(&[2, 2, 3], &[3, 1, 3]));
        assert!(!regression(&[0, 0, 2], &[3, 3, 2]));
    }
}
