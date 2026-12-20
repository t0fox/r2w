use super::{Image, Layout, PathBuilder, colors, fill, ink, layer};
use std::f32::consts::TAU;

struct Pixel {
    ring: usize,
    origin: (f32, f32),
    half: f32,
    vector: (f32, f32),
    spread: f32,
    offset: (f32, f32),
    position: (f32, f32),
}

pub(super) struct Orbit {
    pixels: Vec<Pixel>,
    pub moving: bool,
}

impl Default for Orbit {
    fn default() -> Self {
        let mut pixels = Vec::new();
        let mut add = |ring, x, y, size: f32| {
            let angle = (pixels.len() + 1) as f32 * 2.39996;
            pixels.push(Pixel {
                ring,
                origin: (x, y),
                half: size / 2.,
                vector: (angle.cos(), angle.sin()),
                spread: 52. + 14. * (angle * 1.31).cos(),
                offset: (0., 0.),
                position: (x, y),
            });
        };
        for (ring, (rx, ry, tilt, n, size)) in [
            (40., 40., 0f32, 50, 1.2),
            (37., 17., 0.49, 29, 1.55),
            (38., 18., -0.54, 34, 1.65),
        ]
        .into_iter()
        .enumerate()
        {
            let (s, c) = tilt.sin_cos();
            for i in 0..n {
                let a = TAU * i as f32 / n as f32;
                let (x, y) = (rx * a.cos(), ry * a.sin());
                add(
                    ring,
                    x * c - y * s,
                    x * s + y * c,
                    if i % 6 == 0 { size * 1.65 } else { size },
                );
            }
        }
        // Тот же шрифт 5×7, в Windows последняя буква W.
        let letters = [
            [30, 17, 17, 30, 20, 18, 17],
            [14, 17, 1, 2, 4, 8, 31],
            [17, 17, 17, 21, 21, 21, 10],
        ];
        for (letter, rows) in letters.iter().enumerate() {
            for (row, bits) in rows.iter().enumerate() {
                for col in 0..5 {
                    if bits & (16 >> col) != 0 {
                        add(
                            3,
                            (letter as f32 * 6. + col as f32 - 8.) * 2.18,
                            (row as f32 - 3.) * 2.18,
                            2.,
                        );
                    }
                }
            }
        }
        Orbit {
            pixels,
            moving: false,
        }
    }
}

impl Orbit {
    pub fn step(&mut self, t: f32, dt: f32, cursor: Option<(f32, f32)>, motion: bool) {
        let rotations = [
            (0., 1.),
            (-TAU * t / 26.).sin_cos(),
            (TAU * t / 20.).sin_cos(),
            (0., 1.),
        ];
        let ease = 1. - (-dt.min(0.032) / if cursor.is_some() { 0.058 } else { 0.115 }).exp();
        self.moving = false;
        for p in &mut self.pixels {
            let (s, c) = rotations[p.ring];
            let (ox, oy) = p.origin;
            let (x, y) = (ox * c - oy * s, ox * s + oy * c);
            let (tx, ty) = cursor.map_or((0., 0.), |(mx, my)| {
                let (dx, dy) = (x - mx, y - my);
                let dist = dx.hypot(dy);
                let force = p.spread * (1. - dist / 105.).max(0.);
                let bias = 0.34 / dist.max(1.);
                (
                    force * (p.vector.0 + bias * dx),
                    force * (p.vector.1 + bias * dy) * 0.82,
                )
            });
            let (dx, dy) = &mut p.offset;
            *dx += (tx - *dx) * ease;
            *dy += (ty - *dy) * ease;
            if !motion || cursor.is_none() && dx.hypot(*dy) < 0.12 {
                (*dx, *dy) = (0., 0.);
            } else {
                self.moving = true;
            }
            p.position = (x + *dx, y + *dy);
        }
    }

    pub fn draw(&self, layout: Layout) -> Image {
        let size = (layout.unit() * if layout.small { 126. } else { 158. } * 2.5)
            .round()
            .max(1.) as u32;
        let scale = size as f32 / 250.;
        let mid = size as f32 / 2.;
        let accent = colors(layout.light)[0];
        let text = if layout.light {
            [22, 39, 47]
        } else {
            [231, 236, 239]
        };
        layer(size, size, |map| {
            let mut disc = PathBuilder::new();
            disc.push_circle(mid, mid, 43. * scale);
            fill(map, disc, &ink(accent, 6));
            let mut paths: [PathBuilder; 4] = Default::default();
            for p in &self.pixels {
                let path = &mut paths[p.ring];
                let x = mid + p.position.0 * scale;
                let y = mid + p.position.1 * scale;
                let h = p.half * scale;
                let r = 0.4 * scale;
                path.move_to(x - h + r, y - h);
                path.line_to(x + h - r, y - h);
                path.quad_to(x + h, y - h, x + h, y - h + r);
                path.line_to(x + h, y + h - r);
                path.quad_to(x + h, y + h, x + h - r, y + h);
                path.line_to(x - h + r, y + h);
                path.quad_to(x - h, y + h, x - h, y + h - r);
                path.line_to(x - h, y - h + r);
                path.quad_to(x - h, y - h, x - h + r, y - h);
                path.close();
            }
            for (i, path) in paths.into_iter().enumerate() {
                fill(
                    map,
                    path,
                    &ink(if i == 3 { text } else { accent }, [122, 153, 219, 255][i]),
                );
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pointer_scatters_all_layers_then_they_settle_and_pause_clears_offsets() {
        let mut orbit = Orbit::default();
        let initial: Vec<_> = orbit.pixels.iter().map(|p| p.position).collect();
        assert_eq!(
            orbit.pixels.iter().filter(|p| p.ring < 3).count(),
            50 + 29 + 34
        );
        orbit.step(0., 0.016, Some((0., 0.)), true);
        assert!(orbit.moving && orbit.pixels.iter().all(|p| p.position != p.origin));
        for _ in 0..40 {
            orbit.step(0., 0.032, None, true);
        }
        assert!(!orbit.moving);
        assert!(orbit.pixels.iter().map(|p| p.position).eq(initial));
        orbit.step(1., 0.016, Some((12., -8.)), true);
        orbit.step(1., 0.016, None, false);
        assert!(!orbit.moving);
        assert!(orbit.pixels.iter().all(|p| p.offset == (0., 0.)));
        assert!(orbit.pixels.iter().any(|p| p.position != p.origin));
        assert!(
            orbit
                .pixels
                .iter()
                .filter(|p| p.ring == 3)
                .all(|p| p.position == p.origin)
        );
    }
}
