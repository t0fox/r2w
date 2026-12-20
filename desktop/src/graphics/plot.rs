//! Геометрия графика нагрузки из renderCpuHistory (r2o-panel e34cb8a).
//! Размеры в физических пикселях. Один буфер с предумноженной альфой
//! одновременно служит поверхностью растеризатора и изображением Slint.
use super::{Image, Rgba8Pixel, SharedPixelBuffer, colors};
use tiny_skia::{FillRule, LineCap, LineJoin, Paint, PathBuilder, PixmapMut, Stroke, Transform};

pub type Series = std::rc::Rc<[(u64, Option<f64>)]>;

pub fn ceiling(peak: f64) -> f64 {
    (peak / 25.).ceil().max(1.) * 25.
}

pub struct Plot {
    pub points: Series,
    pub end: u64,
    pub span: u64,
    pub cpu: bool,
}

impl Plot {
    pub fn render(&self, width: i32, height: i32, light: bool) -> Image {
        if width < 1 || height < 1 {
            return Image::default();
        }
        let (w, h) = (width.min(4096) as u32, height.min(640) as u32);
        let mut pixels = SharedPixelBuffer::<Rgba8Pixel>::new(w, h);
        let mut map = PixmapMut::from_bytes(pixels.make_mut_bytes(), w, h).unwrap();
        self.draw(&mut map, light);
        Image::from_rgba8_premultiplied(pixels)
    }

    fn draw(&self, map: &mut PixmapMut<'_>, light: bool) {
        let w = map.width() as f32;
        let h = map.height() as f32;
        let overview = self.span <= 300;
        let scale = h / if overview { 106. } else { 140. };
        let [accent, gold, grid] = colors(light);
        let [r, g, b] = if self.cpu { accent } else { gold };
        let mut paint = Paint::default();
        paint.set_color_rgba8(grid[0], grid[1], grid[2], 255);
        let t = Transform::identity();
        let top = 10. * scale;
        let base = h - 8. * scale;
        let right = (w - 8. * scale).max(1.);
        let mut grid = PathBuilder::new();
        for y in [top, (base + top) / 2., base] {
            let mut x = 0.;
            while x < right {
                grid.move_to(x, y);
                grid.line_to((x + 4. * scale).min(right), y);
                x += 9. * scale;
            }
        }
        if let Some(path) = grid.finish() {
            map.stroke_path(
                &path,
                &paint,
                &Stroke {
                    width: 0.8 * scale,
                    ..Default::default()
                },
                t,
                None,
            );
        }
        // В суточном архиве на один столбец могут попасть несколько замеров.
        // Разрыв измеряем от конца предыдущего столбца до начала следующего.
        // За сутки ширина одного пикселя по времени может превышать порог разрыва.
        let mut bins = vec![None::<(u64, u64, f64)>; map.width() as usize];
        let mut peak = 0_f64;
        for &(at, sample) in self.points.iter() {
            let Some(v) = sample.filter(|v| v.is_finite() && *v >= 0.) else {
                continue;
            };
            let Some(age) = self.end.checked_sub(at).filter(|age| *age <= self.span) else {
                continue;
            };
            let pos = (right * (1. - age as f32 / self.span as f32)).round() as usize;
            let col = pos.min(bins.len() - 1);
            let (start, max) = bins[col].map_or((at, v), |(start, _, n)| (start, n.max(v)));
            bins[col] = Some((start, at, max));
            peak = peak.max(max);
        }
        let high = if overview {
            ceiling(peak)
        } else if self.cpu {
            100.
        } else {
            peak.max(1.)
        };
        let gap = if overview { 5 } else { 46 };
        let mut path = PathBuilder::new();
        let mut area = PathBuilder::new();
        let mut last = None::<(u64, f32, f32)>;
        let mut first = 0.;
        let close = |area: &mut PathBuilder, first: f32, x: f32| {
            area.line_to(x, base);
            area.line_to(first, base);
            area.close();
        };
        for (x, entry) in bins.into_iter().enumerate() {
            let Some((start, at, v)) = entry else {
                continue;
            };
            let x = x as f32;
            let y = base - (base - top) * (v / high).min(1.) as f32;
            if let Some((_, x0, y0)) = last.filter(|(prev, _, _)| start.abs_diff(*prev) <= gap) {
                let mid = (x + x0) / 2.;
                for target in [&mut path, &mut area] {
                    target.cubic_to(mid, y0, mid, y, x, y);
                }
            } else {
                if let Some((_, x0, _)) = last {
                    close(&mut area, first, x0);
                }
                first = x;
                path.move_to(x, y);
                path.line_to(x, y);
                area.move_to(x, y);
            }
            last = Some((at, x, y));
        }
        let Some((_, x, y)) = last else { return };
        close(&mut area, first, x);
        if let Some(fill) = area.finish() {
            paint.set_color_rgba8(r, g, b, 23);
            map.fill_path(&fill, &paint, FillRule::Winding, t, None);
        }
        if let Some(line) = path.finish() {
            paint.set_color_rgba8(r, g, b, 255);
            map.stroke_path(
                &line,
                &paint,
                &Stroke {
                    width: 2. * scale,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    ..Default::default()
                },
                t,
                None,
            );
        }
        for (radius, a) in [(8., 22), (4., 255)] {
            paint.set_color_rgba8(r, g, b, a);
            if let Some(dot) = PathBuilder::from_circle(x, y, radius * scale) {
                map.fill_path(&dot, &paint, FillRule::Winding, t, None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn day_view_joins_dense_columns_but_keeps_an_outage_blank() {
        let plot = Plot {
            points: (0..=86400)
                .step_by(15)
                .filter(|t| !(38000..48000).contains(t))
                .map(|t| (t, Some(50.)))
                .collect(),
            end: 86400,
            span: 86400,
            cpu: true,
        };
        for width in [320, 900, 2048] {
            let mut pixels = tiny_skia::Pixmap::new(width, 140).unwrap();
            plot.draw(&mut pixels.as_mut(), true);
            let filled = |x| pixels.pixel(x, 90).unwrap().alpha() > 0;
            assert!((2..width / 3).all(filled));
            assert!(!filled(width / 2));
            assert!((width * 2 / 3..width - 10).all(filled));
        }
    }

    #[test]
    fn adaptive_plot_has_continuous_smoothed_edges_and_gaps_at_each_dpi() {
        assert_eq!(
            [ceiling(1.), ceiling(25.), ceiling(25.1), ceiling(98.)],
            [25., 25., 50., 100.]
        );
        let plot = Plot {
            points: vec![(0, Some(0.)), (3, Some(100.)), (60, Some(15.))].into(),
            end: 60,
            span: 60,
            cpu: true,
        };
        for height in [106, 133, 159, 212] {
            let mut pixels = tiny_skia::Pixmap::new(440, height).unwrap();
            plot.draw(&mut pixels.as_mut(), false);
            let samples = pixels.data().chunks_exact(4);
            assert!(
                samples
                    .clone()
                    .any(|p| p[3] > 45 && p[3] < 245 && p[1] > p[0] + 15)
            );
            let nonempty = |y| (0..27).any(|x| pixels.pixel(x, y).unwrap().alpha() > 115);
            assert!((height / 8..height * 7 / 8).all(nonempty));
            assert_eq!(pixels.pixel(180, height / 3).unwrap().alpha(), 0);
            assert!(
                samples
                    .into_iter()
                    .all(|p| p[..3].iter().all(|c| *c <= p[3]))
            );
        }
    }
}
