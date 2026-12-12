//! Небольшие растровые слои панели. Построение графиков не зависит от частоты анимации.
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::f32::consts::TAU;
type Color = [u8; 3];
fn colors(light: bool) -> [Color; 3] {
    if light {
        [[18, 109, 116], [144, 85, 29], [195, 209, 215]]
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
fn dot(b: &mut [u8], w: usize, x: f32, y: f32, c: Color, a: f32) {
    let fx = x.fract();
    let fy = y.fract();
    let x = x as usize;
    let y = y as usize;
    for (dy, z) in [(0, 1. - fy), (1, fy)] {
        pixel(b, w, x, y + dy, c, (a * z * (1. - fx)) as u8);
        pixel(b, w, x + 1, y + dy, c, (a * z * fx) as u8);
    }
}
pub fn wave(t: f32, light: bool) -> Image {
    let [cyan, gold, _] = colors(light);
    let mut surface = Canvas::new(480, 192);
    let b = surface.0.make_mut_bytes();
    for i in 0..156 {
        let x = i as f32 / 156.;
        let u = x * TAU;
        for row in 0..24 {
            let v = row as f32 / 23.;
            let phase = u * 1.6 + t * 0.68 + v * 1.5;
            let (sin, cos) = phase.sin_cos();
            let y =
                134. - x * 64. + sin * 24. + (u * 2.7 - t - v * 3.).cos() * 9. + (v - 0.5) * 39.;
            let alpha = (x * 2.).min(1.) * (50. + 65. * cos.abs());
            dot(b, 480, x * 480., y, cyan, alpha);
            let z = 126. - x * 56. + (u * 1.8 + t * 0.5 - v * 2.7).sin() * 33. + v * 36. - 16.;
            dot(b, 480, x * 480., z, gold, alpha * 0.66);
        }
    }
    for i in 0..157u32 {
        pixel(
            b,
            480,
            (i * 719 % 480) as usize,
            (i * i * 73 % 191) as usize,
            cyan,
            17,
        );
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
