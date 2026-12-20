//! initSignal и tracePixels из r2o-panel/assets/panel-motion.js (e34cb8a).
//! При resize строим две маски с шагом в логических пикселях. В кадре
//! меняем матрицы как в panel.css, интерполируем альфу до вывода в Slint.
use super::{Image, Rgba8Pixel, SharedPixelBuffer, colors};
use std::time::{Duration, Instant};

#[derive(Default)]
pub struct Clock {
    last: Option<Instant>,
    elapsed: Duration,
}
impl Clock {
    pub fn tick(&mut self, now: Instant, playing: bool) -> (f32, f32) {
        let last = self.last;
        self.last = playing.then_some(now);
        // Не догоняем время свёрнутого окна или скрытого раздела.
        if playing
            && let Some(delta) = last.map(|at| now.saturating_duration_since(at))
            && delta < Duration::from_millis(200)
        {
            self.elapsed += delta;
        }
        let seconds = self.elapsed.as_secs_f64();
        (phase(seconds / 10.), phase(seconds / 7.))
    }
}

// CSS ease-in-out = cubic-bezier(.42,0,.58,1), alternate.
fn phase(t: f64) -> f32 {
    let x = 1. - (t % 2. - 1.).abs();
    let mut u = x;
    for _ in 0..4 {
        let err = u * (1.26 + u * (-0.78 + 0.52 * u)) - x;
        u -= err / (1.26 + 1.56 * u * (u - 1.));
    }
    (u * u * (3. - 2. * u)) as f32
}

struct Mask {
    width: usize,
    height: usize,
    pixels: Vec<u8>,
    occupied: Vec<u8>,
}
impl Mask {
    fn blend(&mut self, x: usize, y: usize, alpha: f32) {
        let old = &mut self.pixels[y * self.width + x];
        *old += ((255 - *old) as f32 * alpha).round() as u8;
    }

    fn square(&mut self, x: f32, y: f32, size: f32, alpha: f32) {
        for j in y as usize..((y + size).ceil() as usize).min(self.height) {
            let h = (y + size).min(j as f32 + 1.) - y.max(j as f32);
            for i in x as usize..((x + size).ceil() as usize).min(self.width) {
                let w = (x + size).min(i as f32 + 1.) - x.max(i as f32);
                self.blend(i, j, w * h * alpha);
            }
        }
    }

    fn circle(&mut self, x: f32, y: f32, r: f32, alpha: f32) {
        if alpha <= 0. {
            return;
        }
        for j in (y - r) as usize..((y + r).ceil() as usize).min(self.height) {
            for i in (x - r) as usize..((x + r).ceil() as usize).min(self.width) {
                // Покрытие пикселя по четырём горизонтальным сечениям круга.
                let mut area = 0.;
                for sub in [0.125, 0.375, 0.625, 0.875] {
                    let dy = j as f32 + sub - y;
                    let dx = (r * r - dy * dy).max(0.).sqrt();
                    area += ((x + dx).min(i as f32 + 1.) - (x - dx).max(i as f32)).max(0.);
                }
                self.blend(i, j, area * 0.25 * alpha);
            }
        }
    }

    fn line(&mut self, a: (f32, f32), b: (f32, f32), width: f32, alpha: f32) {
        if alpha <= 0. {
            return;
        }
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let len = dx.hypot(dy);
        let (u, v) = (dx / len, dy / len);
        let edge = (width + 1.) * 0.5;
        for j in
            (a.1.min(b.1) - edge) as usize..((a.1.max(b.1) + edge).ceil() as usize).min(self.height)
        {
            for i in (a.0 - edge) as usize..((b.0 + edge).ceil() as usize).min(self.width) {
                let (x, y) = (i as f32 + 0.5 - a.0, j as f32 + 0.5 - a.1);
                let along = x * u + y * v;
                let across = (x * v - y * u).abs();
                let area = (along.min(len - along) + 0.5).clamp(0., 1.)
                    * (edge - across).clamp(0., width.min(1.));
                self.blend(i, j, area * alpha);
            }
        }
    }

    fn build(w: f32, h: f32, dpi: f32, front: bool) -> Self {
        let width = (w * dpi).round() as usize;
        let height = (h * dpi).round() as usize;
        let mut out = Self {
            width,
            height,
            pixels: vec![0; width * height],
            occupied: vec![0; (width.div_ceil(16) + 1) * height],
        };
        let cols = (w / 4.).round().max(100.) as usize;
        let mut seed = if front { 8724_u64 } else { 8723 };
        let mut rand = || {
            seed = seed * 16807 % 2147483647;
            seed as f32 / 2147483647.
        };
        let (w, h) = (w * dpi, h * dpi);
        let bell = |x: f32| (-x * x).exp();
        let contour = |x: f32, z: f32| {
            let value = if front {
                0.85 - 0.26 * bell((x - 0.38 + 0.18 * z) / 0.16)
                    - (0.72 - 0.29 * z) * bell((x - 0.704 - 0.12 * z) / (0.118 + 0.084 * z))
                    - 0.41 * bell((x - 1.05 + 0.04 * z) / 0.12)
                    + 0.11 * (13. * x - 4.5 * z).sin()
            } else {
                0.75 - (0.43 - 0.13 * z) * bell((x - 0.53 + 0.15 * z) / 0.12)
                    - (0.61 - 0.15 * z) * bell((x - 0.96 + 0.09 * z) / 0.17)
                    + 0.12 * (10. * x + 3.8 * z).sin()
            };
            value * h
        };
        let rows = if front { 32 } else { 28 };
        for j in 0..rows {
            let z = j as f32 / (rows - 1) as f32;
            for i in 0..=cols {
                let x = (i as f32 + j as f32 * 0.26) / cols as f32;
                let y = contour(x, z);
                let intensity = (0.94 - 0.54 * z)
                    * (x * 2.85 - 0.82).clamp(0., 1.)
                    * if front { 1. } else { 0.68 };
                let radius = (0.92 - 0.18 * z) * (0.8 + 0.35 * rand()) * dpi;
                out.circle(x * w, y, radius, intensity);
                if rand() > 0.958 {
                    let alpha = intensity * rand();
                    out.square(x * w, y + (rand() - 0.5) * h * 0.63, radius * 1.8, alpha);
                }
            }
            if j % 4 == 0 {
                let mut prev = (0., contour(0., z));
                for k in 1..=cols {
                    let u = k as f32 / cols as f32;
                    let v = (k - 1) as f32 / cols as f32;
                    let next = (u * w, contour(u, z));
                    let alpha = ((v - 0.3) * 2.5).clamp(0., 1.) * if front { 0.34 } else { 0.19 };
                    out.line(prev, next, 0.65 * dpi, alpha);
                    prev = next;
                }
            }
        }
        for _ in 0..135 {
            let x = 0.24 + rand() * 0.76;
            let y = rand();
            let alpha = rand() * 0.5 * x;
            out.square(x * w, y * h, (1. + rand() * 1.5) * dpi, alpha);
        }
        // По 16 соседних пикселей маски. Последний блок строки всегда пуст.
        let stride = width.div_ceil(16) + 1;
        for (y, row) in out.pixels.chunks_exact(width).enumerate() {
            for (x, block) in row.chunks(16).enumerate() {
                if block.iter().any(|&v| v != 0) {
                    for j in y.saturating_sub(2)..(y + 2).min(height) {
                        out.occupied[j * stride + x] = 1;
                    }
                }
            }
        }
        out
    }

    // Обратное преобразование translate + scale + skewY вокруг 70% × 65%.
    // Целая часть даёт координаты, младший байт — коэффициент интерполяции.
    fn paint(&self, out: &mut [u8], front: bool, phase: f32, rgb: [u8; 3]) {
        let (sx, sy, tx, ty, skew) = if front {
            (
                1.04 + phase * 0.10,
                0.94 + phase * 0.15,
                0.01 - phase * 0.025,
                -0.02 * phase,
                (1. - 3. * phase).to_radians().tan(),
            )
        } else {
            (
                1.05 + phase * 0.05,
                0.92 + phase * 0.16,
                -0.02 + phase * 0.04,
                0.03 - 0.05 * phase,
                0.,
            )
        };
        let (w, h) = (self.width as f32, self.height as f32);
        let dx = (65536. / sx).round() as i32;
        let dy = (-skew * 65536. / sx).round() as i32;
        let ox = (0.5 - (0.70 + tx) * w) / sx;
        let start_x = ((ox + 0.70 * w - 0.5) * 65536.).round() as i32;
        for (row, pixels) in out.chunks_exact_mut(self.width * 4).enumerate() {
            let oy = (row as f32 + 0.5 - (0.65 + ty) * h) / sy;
            let mut y = ((oy + 0.65 * h - skew * ox - 0.5) * 65536.).round() as i32;
            let mut x = start_x;
            // За 16 шагов смещение по X меньше 16, по Y меньше 1.
            // С учётом интерполяции 2×2 достаточно двух соседних блоков
            // и строк от iy - 1 до iy + 2, учтённых в occupied.
            for block in pixels.chunks_mut(16 * 4) {
                let (ix, iy) = ((x >> 16) as usize, (y >> 16) as usize);
                if ix < self.width && iy < self.height {
                    let i = iy * (self.width.div_ceil(16) + 1) + ix / 16;
                    if self.occupied[i] | self.occupied[i + 1] == 0 {
                        x += dx * 16;
                        y += dy * 16;
                        continue;
                    }
                }
                for dst in block.chunks_exact_mut(4) {
                    let (ix, iy) = ((x >> 16) as usize, (y >> 16) as usize);
                    let (fx, fy) = (((x >> 8) & 255) as u32, ((y >> 8) & 255) as u32);
                    x += dx;
                    y += dy;
                    if ix >= self.width - 1 || iy >= self.height - 1 {
                        continue;
                    }
                    let pos = iy * self.width + ix;
                    let sample = |i: usize| {
                        self.pixels[i] as u32 * (256 - fx) + self.pixels[i + 1] as u32 * fx
                    };
                    let a =
                        (sample(pos) * (256 - fy) + sample(pos + self.width) * fy + 32768) >> 16;
                    if a == 0 {
                        continue;
                    }
                    for (channel, c) in dst.iter_mut().zip([rgb[0], rgb[1], rgb[2], 255]) {
                        *channel = ((c as u32 * a + *channel as u32 * (255 - a) + 127) / 255) as u8;
                    }
                }
            }
        }
    }
}

#[derive(Default)]
pub struct Raster {
    size: (f32, f32, f32),
    layers: Option<[Mask; 2]>,
}

impl Raster {
    pub fn draw(
        &mut self,
        w: f32,
        h: f32,
        scale: f32,
        swell: f32,
        drift: f32,
        light: bool,
    ) -> Image {
        if !(2.0..=16384.).contains(&w) || !(2.0..=512.).contains(&h) {
            return Image::default();
        }
        let dpi = scale.clamp(1., 2.).min(1800. / w);
        let key = (w, h, dpi);
        if self.size != key {
            self.size = key;
            self.layers = None;
        }
        let [back, front] = self
            .layers
            .get_or_insert_with(|| [Mask::build(w, h, dpi, false), Mask::build(w, h, dpi, true)]);
        let [teal, bronze, _] = colors(light);
        let mut pixels =
            SharedPixelBuffer::<Rgba8Pixel>::new(back.width as u32, back.height as u32);
        let out = pixels.make_mut_bytes();
        back.paint(out, false, swell, bronze);
        front.paint(out, true, drift, teal);
        Image::from_rgba8_premultiplied(pixels)
    }
}

const LIFE: f32 = 0.510;
const LIMIT: usize = 40;

fn trace(from: Option<(i32, i32)>, to: (i32, i32), mut emit: impl FnMut(i32, i32)) {
    let Some((x, y)) = from else {
        emit(to.0, to.1);
        return;
    };
    let (dx, dy) = (to.0 - x, to.1 - y);
    let steps = dx.abs().max(dy.abs()).min(5);
    for i in 1..=steps {
        let lerp = |d| ((d * i) as f32 / steps as f32 + 0.5).floor() as i32;
        emit(x + lerp(dx), y + lerp(dy));
    }
}

pub fn bind(ui: &crate::Panel) {
    use crate::{D, WavePixel};
    use slint::{ComponentHandle, Model, VecModel};
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };
    let d = ui.global::<D>();
    let cache = RefCell::new(Raster::default());
    d.on_wave_raster(move |w, h, dpi, swell, drift, light| {
        cache.borrow_mut().draw(w, h, dpi, swell, drift, light)
    });
    let pixels = Rc::new(VecModel::<WavePixel>::default());
    d.set_wave_trail(pixels.clone().into());
    let last = Rc::new(Cell::new(None));
    let clock = Instant::now();
    let weak = ui.as_weak();
    d.on_wave_pointer({
        let pixels = pixels.clone();
        let last = last.clone();
        let weak = weak.clone();
        move |x, y, inside| {
            let Some(ui) = weak.upgrade() else {
                return;
            };
            let d = ui.global::<D>();
            let hover = inside && d.get_motion();
            d.set_wave_hover(hover);
            if !hover {
                last.set(None);
                return;
            }
            let point = ((x / 12.).floor() as i32, (y / 12.).floor() as i32);
            let at = clock.elapsed().as_secs_f32();
            trace(last.replace(Some(point)), point, |col, row| {
                if pixels.row_count() >= LIMIT {
                    pixels.remove(0);
                }
                pixels.push(WavePixel {
                    x: col * 12 + 6,
                    y: row * 12 + 6,
                    at,
                    bronze: (col + row) % 5 == 0,
                });
            });
        }
    });
    d.on_wave_fade(move |reset| {
        let Some(ui) = weak.upgrade() else {
            return;
        };
        let d = ui.global::<D>();
        if reset {
            last.set(None);
            d.set_wave_hover(false);
            pixels.clear();
        } else {
            let now = clock.elapsed().as_secs_f32();
            while pixels.row_data(0).is_some_and(|p| now - p.at >= LIFE) {
                pixels.remove(0);
            }
            d.set_wave_now(now);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn css_phases_pause_and_resume_without_catching_up() {
        let mut clock = Clock::default();
        let start = Instant::now();
        let mut tick = |millis, playing| clock.tick(start + Duration::from_millis(millis), playing);
        assert_eq!(tick(0, true), (0., 0.));
        for i in 1..35 {
            tick(i * 100, true);
        }
        let mid = tick(3500, true);
        // drift = 3.5 / 7, swell = 3.5 / 10 с CSS ease-in-out.
        assert!((mid.0 - 0.25548562).abs() < 0.00001);
        assert_eq!(mid.1, 0.5);
        assert_eq!(tick(3510, false), mid);
        assert_eq!(tick(12000, true), mid);
        for i in 1..35 {
            tick(12000 + i * 100, true);
        }
        assert_eq!(tick(15500, true).1, 1.);
        assert!(tick(15600, true).1 < 1.);
        assert_eq!(phase(1.75), phase(0.25));
    }

    #[test]
    fn trail_skips_repeats_and_caps_fast_moves_at_five_cells() {
        let mut cells = Vec::new();
        let mut emit = |x, y| cells.push((x, y));
        trace(None, (0, 1), &mut emit);
        trace(Some((0, 1)), (0, 1), &mut emit);
        trace(Some((0, 1)), (2, 0), &mut emit);
        trace(Some((2, 0)), (12, 5), &mut emit);
        assert_eq!(
            cells,
            [
                (0, 1),
                (1, 1),
                (2, 0),
                (4, 1),
                (6, 2),
                (8, 3),
                (10, 4),
                (12, 5)
            ]
        );
    }

    #[test]
    fn skipping_empty_blocks_matches_full_interpolation() {
        for dpi in [1., 1.5, 2.] {
            for front in [false, true] {
                let mut mask = Mask::build(255.25, 117., dpi, front);
                let original = mask.occupied.clone();
                for phase in [0., 0.25, 0.5, 0.75, 1.] {
                    let mut fast = vec![0; mask.pixels.len() * 4];
                    let mut full = fast.clone();
                    let rgb = [127, 208, 212];
                    mask.paint(&mut fast, front, phase, rgb);
                    mask.occupied.fill(1);
                    mask.paint(&mut full, front, phase, rgb);
                    mask.occupied.copy_from_slice(&original);
                    assert!(fast == full, "dpi {dpi}, front {front}, phase {phase}");
                }
            }
        }
    }

    #[test]
    fn masks_keep_subpixel_coverage_at_fractional_scales() {
        for (dpi, size) in [
            (1., (549, 184)),
            (1.25, (687, 230)),
            (1.5, (824, 276)),
            (2., (1099, 368)),
        ] {
            let mut pixels = vec![0; size.0 * size.1 * 4];
            for (front, rgb) in [(false, [218, 162, 94]), (true, [100, 213, 218])] {
                let mask = Mask::build(549.32, 184., dpi, front);
                assert_eq!((mask.width, mask.height), size);
                mask.paint(&mut pixels, front, 0.5, rgb);
            }
            let mut levels = [false; 256];
            for rgba in pixels.chunks_exact(4) {
                assert!(rgba[..3].iter().all(|v| *v <= rgba[3]));
                levels[rgba[3] as usize] = true;
            }
            assert!(levels.iter().filter(|v| **v).count() > 180);
        }
    }
}
