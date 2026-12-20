//! Небольшие растровые слои панели. Построение графиков не зависит от частоты анимации.
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::f32::consts::TAU;
type Color = [u8; 3];
fn colors(light: bool) -> [Color; 3] {
    if light {
        [[18, 109, 116], [135, 78, 24], [214, 224, 227]]
    } else {
        [[127, 208, 212], [215, 164, 91], [37, 48, 57]]
    }
}
struct Canvas(SharedPixelBuffer<Rgba8Pixel>);
impl Canvas {
    fn new(w: u32, h: u32) -> Self {
        Self(SharedPixelBuffer::new(w, h))
    }
    fn done(self) -> Image {
        Image::from_rgba8(self.0)
    }
}
fn pixel(b: &mut [u8], w: usize, x: usize, y: usize, c: Color, a: u8) {
    if x >= w || y >= b.len() / (4 * w) {
        return;
    }
    let pos = 4 * (y * w + x);
    b[pos..pos + 4].copy_from_slice(&[c[0], c[1], c[2], a]);
}
// Геометрия initSignal из r2o-panel/assets/panel-motion.js (af00613).
// Растры строятся один раз на тему. В кадре меняются только границы
// двух Image, без выделения пиксельных буферов и повторного расчёта сетки.
pub fn wave(front: bool, light: bool) -> Image {
    const W: usize = 640;
    const H: usize = 224;
    const COLS: usize = W / 4;
    let [cyan, amber, _] = colors(light);
    let color = if front { cyan } else { amber };
    let mut surface = Canvas::new(W as u32, H as u32);
    let b = surface.0.make_mut_bytes();
    let mut seed = if front { 8724_u64 } else { 8723 };
    let mut random = || {
        seed = seed * 16807 % 2147483647;
        seed as f32 / 2147483647.
    };
    let bell = |x: f32| (-x * x).exp();
    let contour = |x: f32, z: f32| {
        let v = if front {
            0.85 - 0.26 * bell((x - 0.38 + 0.18 * z) / 0.16)
                - (0.72 - 0.29 * z) * bell((x - 0.704 - 0.12 * z) / (0.118 + 0.084 * z))
                - 0.41 * bell((x - 1.05 + 0.04 * z) / 0.12)
                + 0.11 * (13. * x - 4.5 * z).sin()
        } else {
            0.75 - (0.43 - 0.13 * z) * bell((x - 0.53 + 0.15 * z) / 0.12)
                - (0.61 - 0.15 * z) * bell((x - 0.96 + 0.09 * z) / 0.17)
                + 0.12 * (10. * x + 3.8 * z).sin()
        };
        v * H as f32
    };
    let mut dot = |x: f32, y: f32, radius: f32, opacity: f32| {
        if opacity <= 0. || x < 0. || y < 0. || x >= W as f32 || y >= H as f32 {
            return;
        }
        for j in (y as usize).saturating_sub(1)..(y as usize + 2).min(H) {
            for i in (x as usize).saturating_sub(1)..(x as usize + 2).min(W) {
                let dx = x - i as f32;
                let dy = y - j as f32;
                let a = opacity * (radius + 0.5 - (dx * dx + dy * dy).sqrt()).clamp(0., 1.);
                let old = b[(j * W + i) * 4 + 3] as f32;
                pixel(b, W, i, j, color, (old + (255. - old) * a).round() as u8);
            }
        }
    };
    let rows = if front { 32 } else { 28 };
    for row in 0..rows {
        let z = row as f32 / (rows - 1) as f32;
        for i in 0..=COLS {
            let x = (i as f32 + row as f32 * 0.26) / COLS as f32;
            let y = contour(x, z);
            let feather = (x * 2.85 - 0.82).clamp(0., 1.);
            let alpha = (0.94 - 0.54 * z) * feather * if front { 1. } else { 0.68 };
            let radius = (0.92 - 0.18 * z) * (0.8 + 0.35 * random());
            dot(x * W as f32, y, radius, alpha);
            if random() > 0.958 {
                let glow = alpha * random();
                dot(
                    x * W as f32,
                    y + (random() - 0.5) * H as f32 * 0.63,
                    radius,
                    glow,
                );
            }
        }
        if row % 4 == 0 {
            let mut last = contour(0., z);
            for i in 1..=COLS {
                let x = i as f32 / COLS as f32;
                let y = contour(x, z);
                let alpha = ((x - 0.3) * 2.5).clamp(0., 1.) * if front { 0.34 } else { 0.19 };
                let steps = ((y - last).abs().ceil() as usize).max(W / COLS);
                for k in 0..steps {
                    let t = k as f32 / steps as f32;
                    let xx = (i as f32 - 1. + t) * (W / COLS) as f32;
                    dot(xx, last + t * (y - last), 0.33, alpha);
                }
                last = y;
            }
        }
    }
    for _ in 0..135 {
        let x = 0.24 + random() * 0.76;
        let y = random();
        let opacity = random() * 0.5 * x;
        dot(x * W as f32, y * H as f32, 0.5 + random() * 0.75, opacity);
    }
    surface.done()
}
pub fn globe(t: f32, light: bool) -> Image {
    let [cyan, amber, _] = colors(light);
    let mut surface = Canvas::new(176, 176);
    let b = surface.0.make_mut_bytes();
    for i in 0..820 {
        let y = 1. - i as f32 / 410.;
        let r = (1. - y * y).sqrt();
        let (x, z) = (i as f32 * 2.399963 + t * 0.53).sin_cos();
        if z > 0. {
            let x = (87. + r * x * 77.) as usize;
            let y = (87. + y * 77.) as usize;
            let a = (42. + z * 159.) as u8;
            for k in 0..4 {
                pixel(
                    b,
                    176,
                    x + k % 2,
                    y + k / 2,
                    if i % 7 == 0 { amber } else { cyan },
                    a,
                );
            }
        }
    }
    for (i, rows) in [
        [30, 17, 17, 30, 20, 18, 17],
        [14, 17, 1, 2, 4, 8, 31],
        [17, 17, 17, 21, 21, 21, 10],
    ]
    .into_iter()
    .enumerate()
    {
        for (j, m) in rows.into_iter().enumerate() {
            for k in 0..5 {
                if m & (16 >> k) != 0 {
                    for l in 0..9 {
                        pixel(
                            b,
                            176,
                            55 + i * 23 + k * 4 + l % 3,
                            73 + 4 * j + l / 3,
                            cyan,
                            255,
                        );
                    }
                }
            }
        }
    }
    surface.done()
}
pub fn ring(ratio: f32, light: bool) -> Image {
    let [cyan, amber, edge] = colors(light);
    let mut surface = Canvas::new(250, 250);
    let b = surface.0.make_mut_bytes();
    for y in 0..250 {
        for x in 0..250 {
            let (u, v) = (x as f32 - 125., y as f32 - 125.);
            let d = ((u * u + v * v).sqrt() - 111.).abs();
            if d < 10. {
                let turn = u.atan2(-v).rem_euclid(TAU) / TAU;
                let c = if ratio < 0. {
                    edge
                } else if turn < ratio {
                    cyan
                } else {
                    amber
                };
                pixel(b, 250, x, y, c, (255. * (10. - d).min(1.)) as u8);
            }
        }
    }
    surface.done()
}
pub type Series = Vec<(u64, Option<f64>)>;
pub fn plot(points: &Series, now: u64, span: u64, cpu: bool, light: bool) -> Image {
    const W: usize = 870;
    let [accent, gold, grid] = colors(light);
    let mut surface = Canvas::new(W as u32, 198);
    let b = surface.0.make_mut_bytes();
    let c = if cpu { accent } else { gold };
    let mut bins = [None::<f64>; W];
    let mut peak = if cpu { 100_f64 } else { 1. };
    for &(at, value) in points {
        let Some(v) = value else { continue };
        if at > now || now - at > span {
            continue;
        }
        let x = W - 1 - ((now - at) * (W - 1) as u64 / span) as usize;
        bins[x] = Some(bins[x].unwrap_or(0.).max(v));
        peak = peak.max(v);
    }
    for x in 0..W {
        if x % 16 < 8 {
            for y in [20, 99, 178] {
                for j in 0..2 {
                    pixel(b, W, x, y + j, grid, 242);
                }
            }
        }
    }
    let mut previous = None;
    for (x, v) in bins.into_iter().enumerate() {
        let Some(v) = v else { continue };
        let y = 181. - v * 164. / peak;
        let (x0, y0) = previous.unwrap_or((x, y));
        let gap = if span < 310 { 5 } else { 46 };
        let start = if (x - x0) as u64 * span > W as u64 * gap {
            x
        } else {
            x0
        };
        for k in start..=x {
            let height = if x == x0 {
                y
            } else {
                y0 + (y - y0) * (k - x0) as f64 / (x - x0) as f64
            };
            for j in height as usize..194 {
                pixel(b, W, k, j, c, ((194 - j) / 3) as u8);
            }
            for j in 0..4 {
                pixel(b, W, k, height as usize + j, c, 250);
            }
        }
        if start == x {
            for j in 0..8 {
                for k in 0..8 {
                    pixel(b, W, (x + j).saturating_sub(4), y as usize + k - 2, c, 255);
                }
            }
        }
        previous = Some((x, y));
    }
    surface.done()
}
