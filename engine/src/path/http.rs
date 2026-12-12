//! Пассивное наблюдение за ответом HTTP/1.x. Пакеты клиента не задерживаются.
use r2o_core::http_response::HttpResponseParser;

const WINDOW: usize = 8192;
const MAX_PARTS: usize = 8;

struct Part {
    seq: u32,
    data: Box<[u8]>,
    fin: bool,
}

pub(super) struct Exchange {
    pub parser: HttpResponseParser,
    pub packets: u32,
    pub request: u64,
    pub origin: u32,
    pending: Vec<Part>,
}

impl Exchange {
    pub fn new(head: bool, request: u64, origin: u32) -> Self {
        Self {
            parser: HttpResponseParser::new(head),
            packets: 0,
            request,
            origin,
            pending: Vec::new(),
        }
    }

    pub fn gap(&self) -> bool {
        !self.pending.is_empty()
    }

    // Сохраняем только короткий разрыв в начальном окне. При потере части
    // потока нельзя выдавать неполный снимок за измеренный обрыв сервера.
    fn defer(&mut self, next: u32, seq: u32, data: &[u8], fin: bool) -> Result<(), ()> {
        let start = seq.wrapping_sub(next) as usize;
        let end = start + data.len();
        if end > WINDOW {
            return Err(());
        }
        let mut bytes = data.len();
        for part in &self.pending {
            let a = part.seq.wrapping_sub(next) as usize;
            let b = a + part.data.len();
            let lo = a.max(start);
            let hi = b.min(end);
            if (part.fin && b < end)
                || (fin && end < b)
                || (lo < hi && data[lo - start..hi - start] != part.data[lo - a..hi - a])
            {
                return Err(());
            }
            if a <= start && end <= b && (!fin || part.fin) {
                return Ok(());
            }
            bytes += part.data.len();
        }
        if bytes > WINDOW || self.pending.len() >= MAX_PARTS {
            return Err(());
        }
        self.pending.push(Part {
            seq,
            data: data.into(),
            fin,
        });
        Ok(())
    }

    fn append(&mut self, next: &mut u32, data: &[u8]) {
        if !data.is_empty() {
            self.packets = self.packets.saturating_add(1);
            self.parser.feed(data, false);
            *next = next.wrapping_add(data.len() as u32);
        }
    }

    // Номера TCP сравниваем по знаковой разности, в том числе через границу u32.
    // До парсера R2O доходят только новые байты непрерывного префикса ответа.
    pub fn feed(
        &mut self,
        next: &mut u32,
        seq: u32,
        data: &[u8],
        mut fin: bool,
    ) -> Result<Option<bool>, ()> {
        let offset = seq.wrapping_sub(*next) as i32;
        if offset > 0 {
            if !data.is_empty() || fin {
                self.defer(*next, seq, data, fin)?;
            }
            return Ok(None);
        }
        let skip = offset.unsigned_abs() as usize;
        if skip > data.len()
            || (skip != 0 && skip == data.len() && !fin)
            || (seq.wrapping_sub(self.origin) as i32) < 0
        {
            return Ok(None);
        }
        let data = &data[skip..];
        for part in &self.pending {
            let offset = part.seq.wrapping_sub(*next) as usize;
            let end = offset + part.data.len();
            if (fin && end > data.len()) || (part.fin && end < data.len()) {
                return Err(());
            }
            if offset < data.len() {
                let n = part.data.len().min(data.len() - offset);
                if data[offset..offset + n] != part.data[..n] {
                    return Err(());
                }
            }
        }
        self.append(next, data);
        while let Some(i) = self
            .pending
            .iter()
            .position(|p| (p.seq.wrapping_sub(*next) as i32) <= 0)
        {
            let part = self.pending.swap_remove(i);
            let skip = next.wrapping_sub(part.seq) as usize;
            if let Some(tail) = part.data.get(skip..) {
                self.append(next, tail);
                fin |= part.fin;
            }
        }
        if fin && !self.parser.is_complete() && self.parser.fixed_body_remaining().is_none() {
            self.parser.feed(&[], true);
        }
        Ok(Some(fin))
    }
}
