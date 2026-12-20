//! Схема telegram-flow-prototype.js из R2O e34cb8a, адаптация для Slint.
//! Состояние частиц живёт между кадрами и не зависит от обновления счётчиков.
mod links;
mod orbit;
use super::{Image, Rgba8Pixel, SharedPixelBuffer, colors};
use crate::D;
use tiny_skia::{FillRule, Paint, PathBuilder, PixmapMut, Transform};

#[derive(Default)]
pub struct Flow {
    orbit: orbit::Orbit,
    links: links::Links,
    layout: Option<Layout>,
    last: Option<f32>,
    rotation: f32,
}

#[derive(Clone, Copy, PartialEq)]
struct Layout {
    w: u32,
    h: u32,
    scale: f32,
    small: bool,
    light: bool,
}

impl Layout {
    fn new(d: &D) -> Self {
        Self {
            w: d.get_telegram_width().clamp(1, 4096) as u32,
            h: d.get_telegram_height().clamp(1, 2048) as u32,
            scale: d.get_telegram_scale().clamp(0.5, 4.),
            small: d.get_telegram_compact(),
            light: d.get_light(),
        }
    }

    fn unit(self) -> f32 {
        self.h as f32 / if self.small { 625. } else { 310. }
    }
}

impl Flow {
    pub fn update(&mut self, snapshot: &engine::Snapshot, motion: bool, t: f32) {
        self.links.update(snapshot, motion, t);
    }
    pub fn frame(&mut self, d: &D, t: f32) {
        if !d.get_diagram() || d.get_worker_edit() {
            self.last = None;
            return;
        }
        let layout = Layout::new(d);
        let resized = self.layout != Some(layout);
        if resized {
            if self
                .layout
                .is_none_or(|old| (old.scale, old.light) != (layout.scale, layout.light))
            {
                d.set_telegram_spot(glow(layout));
            }
            d.set_telegram_pattern(pattern(layout));
            self.layout = Some(layout);
        }
        let motion = d.get_motion() && !d.get_telegram_paused() && d.get_hero_visible();
        let delta = self.last.map_or(0.016, |s| (t - s).clamp(0., 0.05));
        self.last = motion.then_some(t);
        let rotating = motion && self.links.active();
        if rotating {
            self.rotation += delta;
            d.set_telegram_drift(0.5 - 0.5 * (self.rotation * std::f32::consts::PI / 18.).cos());
        }
        let cursor = (motion && d.get_telegram_hover())
            .then(|| (d.get_telegram_x() - 50., d.get_telegram_y() - 50.));
        if resized || rotating || cursor.is_some() || self.orbit.moving {
            self.orbit.step(self.rotation, delta, cursor, motion);
            d.set_globe(self.orbit.draw(layout));
        }
        if let Some(image) = self
            .links
            .frame(layout, resized, motion, t, d.get_telegram_focus())
        {
            d.set_telegram_links(image);
        }
    }
}

fn layer(w: u32, h: u32, draw: impl FnOnce(&mut PixmapMut<'_>)) -> Image {
    let mut buffer = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
    draw(&mut PixmapMut::from_bytes(buffer.make_mut_bytes(), w, h).unwrap());
    Image::from_rgba8_premultiplied(buffer)
}

fn ink([r, g, b]: [u8; 3], alpha: u8) -> Paint<'static> {
    let mut paint = Paint::default();
    paint.set_color_rgba8(r, g, b, alpha);
    paint
}

fn fill(map: &mut PixmapMut<'_>, path: PathBuilder, paint: &Paint<'_>) {
    if let Some(path) = path.finish() {
        map.fill_path(&path, paint, FillRule::Winding, Transform::identity(), None);
    }
}

fn glow(layout: Layout) -> Image {
    use tiny_skia::{GradientStop, Point, RadialGradient, Rect, SpreadMode};
    let [a, b, _] = colors(layout.light);
    let scale = layout.scale;
    let (w, h) = (480. * scale, 300. * scale);
    layer(w as u32, h as u32, |map| {
        let center = Point::from_xy(0., 0.);
        for ([r, g, b], rx, ry) in [(a, 155., 106.), (b, 240., 150.)] {
            let stop = |offset, alpha| {
                GradientStop::new(offset, tiny_skia::Color::from_rgba8(r, g, b, alpha))
            };
            let shader = RadialGradient::new(
                center,
                0.,
                center,
                1.,
                vec![stop(0., 22), stop(1., 0)],
                SpreadMode::Pad,
                Transform::from_scale(rx * scale, ry * scale).post_translate(w / 2., h / 2.),
            )
            .unwrap();
            let paint = Paint {
                shader,
                ..Paint::default()
            };
            map.fill_rect(
                Rect::from_xywh(0., 0., w, h).unwrap(),
                &paint,
                Transform::identity(),
                None,
            );
        }
    })
}

fn pattern(layout: Layout) -> Image {
    use tiny_skia::Rect;
    let scale = layout.scale;
    let extra = (48. * scale).round() as u32;
    let (w, h) = (layout.w + extra, layout.h + extra);
    layer(w, h, |map| {
        let mut dots = PathBuilder::new();
        let mut glyphs = PathBuilder::new();
        let rows = (h as f32 / (19. * scale)).ceil() as i32;
        let columns = (w as f32 / (9.5 * scale)).ceil() as i32;
        for i in 0..rows {
            for j in 0..columns {
                let (x, y) = (j as f32, i as f32);
                if (x * 0.29 - y * 0.64).sin() + (x * 0.16 + y * 0.35).sin() <= 0.7 {
                    continue;
                }
                let glyph = [
                    [7, 5, 5, 5, 7],
                    [2, 6, 2, 2, 7],
                    [0, 0, 2, 0, 0],
                    [0, 2, 7, 2, 0],
                ][((3 * j + i) % 4) as usize];
                for (line, bits) in glyph.into_iter().enumerate() {
                    for bit in 0..3 {
                        if bits & (4 >> bit) != 0 {
                            glyphs.push_rect(
                                Rect::from_xywh(
                                    (9.5 * x + bit as f32) * scale,
                                    (19. * y + line as f32) * scale,
                                    scale,
                                    scale,
                                )
                                .unwrap(),
                            );
                        }
                    }
                }
            }
        }
        for y in 0..=(h as f32 / (16. * scale)) as usize {
            for x in 0..=(w as f32 / (16. * scale)) as usize {
                dots.push_circle(
                    (x * 16) as f32 * scale,
                    (y * 16) as f32 * scale,
                    0.9 * scale,
                );
            }
        }
        fill(
            map,
            dots,
            &ink(
                colors(layout.light)[2],
                if layout.light { 135 } else { 110 },
            ),
        );
        fill(map, glyphs, &ink(colors(layout.light)[0], 20));
    })
}
