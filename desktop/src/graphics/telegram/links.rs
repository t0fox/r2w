use super::{Image, Layout, PathBuilder, Transform, colors, fill, ink, layer};
use crate::screen::telegram::{dc, lane};
use std::collections::{BTreeMap, BTreeSet};
use tiny_skia::{LineCap, LineJoin, Stroke, StrokeDash};

type Point = (f32, f32);

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Route {
    lane: usize,
    // Нет подтверждённого ответа — показываем только путь до транспорта.
    dc: Option<usize>,
}
struct Pulse {
    route: Route,
    reverse: bool,
    start: f32,
    size: f32,
}

#[derive(Default)]
pub(super) struct Links {
    routes: BTreeSet<Route>,
    previous: BTreeMap<(u64, Route), [u64; 2]>,
    pulses: Vec<Pulse>,
    dirty: bool,
    focus: i32,
}

fn burst(bytes: u64) -> usize {
    match bytes {
        0 => 0,
        1..512 => 1,
        512..4096 => 3,
        _ => 4,
    }
}

impl Links {
    pub fn active(&self) -> bool {
        !self.routes.is_empty()
    }

    pub fn update(&mut self, snapshot: &engine::Snapshot, motion: bool, t: f32) {
        let mut routes = BTreeSet::new();
        let mut current = BTreeMap::new();
        let mut pulses = BTreeMap::<Route, [usize; 2]>::new();
        if let Some(stats) = &snapshot.telegram_activity.runtime {
            for s in &stats.active_sessions {
                let Some(lane) = lane(&s.transport, snapshot.telegram_cf) else {
                    continue;
                };
                let dc = if s.first_response_ms.is_some() {
                    let Some(dc) = dc(s.dc) else { continue };
                    Some(dc)
                } else {
                    None
                };
                let route = Route { lane, dc };
                routes.insert(route);
                let counts = pulses.entry(route).or_insert_with(|| {
                    if self.routes.contains(&route) {
                        [0, 0]
                    } else {
                        [1, usize::from(dc.is_some())]
                    }
                });
                if dc.is_none() {
                    continue;
                }
                let bytes = [s.bytes_from_clients, s.bytes_from_upstreams];
                current.insert((s.id, route), bytes);
                if let Some(last) = self.previous.get(&(s.id, route)) {
                    for i in 0..2 {
                        counts[i] = counts[i].max(burst(bytes[i].saturating_sub(last[i])));
                    }
                }
            }
        }
        self.previous = current;
        self.dirty |= self.routes != routes;
        self.routes = routes;
        self.pulses
            .retain(|p| motion && self.routes.contains(&p.route));
        if !motion {
            return;
        }
        for batch in 0..4 {
            for (&route, &counts) in &pulses {
                for (i, total) in counts.into_iter().enumerate() {
                    if self.pulses.len() >= 24 {
                        return;
                    }
                    if batch < total {
                        self.pulses.push(Pulse {
                            route,
                            reverse: i == 1,
                            start: t + batch as f32 * 0.085,
                            size: 0.65
                                + 0.85 * (0.5 + 0.5 * (self.pulses.len() as f32 * 2.39996).cos()),
                        });
                    }
                }
            }
        }
    }

    pub fn frame(
        &mut self,
        l: Layout,
        resized: bool,
        motion: bool,
        t: f32,
        focus: i32,
    ) -> Option<Image> {
        if !resized && !self.dirty && self.focus == focus && self.pulses.is_empty() {
            return None;
        }
        self.focus = focus;
        if !motion {
            self.pulses.clear();
        }
        self.dirty = !self.pulses.is_empty();
        let unit = l.unit();
        let x_scale = l.w as f32 / if l.small { 360. } else { 960. };
        let tone = if l.light {
            [119, 84, 155]
        } else {
            [183, 161, 236]
        };
        let [accent, _, line] = colors(l.light);
        let tones = [tone, accent];
        let ingress = if l.small {
            vec![(150., 83.), (258. - 126. * 0.42 * unit / x_scale, 83.)]
        } else {
            vec![(158., 142.), (282. - 158. * 0.42, 142.)]
        };
        let dispatch = [0, 1].map(|i| branch(l, i, x_scale));
        let out: BTreeMap<_, _> = self
            .routes
            .iter()
            .filter_map(|&r| Some((r, outgoing(l.small, r.lane, r.dc?))))
            .collect();
        let highlight =
            |r: &Route| focus == r.lane as i32 || r.dc.is_some_and(|dc| focus == dc as i32 + 2);
        let active = self.active();
        let confirmed = !out.is_empty();
        Some(layer(l.w, l.h, |map| {
            let mut draw = |points: &[Point], color, solid: bool, idle: bool, hot: bool| {
                let path = path(points, x_scale, unit);
                let stroke = Stroke {
                    width: (if solid { 1.75 } else { 1.25 }) * unit,
                    line_cap: LineCap::Round,
                    line_join: LineJoin::Round,
                    dash: if solid || idle {
                        None
                    } else {
                        StrokeDash::new(vec![2. * unit, 4. * unit], 0.)
                    },
                    ..Default::default()
                };
                if hot {
                    let glow = Stroke {
                        width: 7. * unit,
                        line_cap: LineCap::Round,
                        ..Default::default()
                    };
                    map.stroke_path(&path, &ink(color, 44), &glow, Transform::identity(), None);
                }
                let alpha = if hot {
                    255
                } else if solid {
                    217
                } else if idle {
                    191
                } else {
                    97
                };
                map.stroke_path(
                    &path,
                    &ink(color, alpha),
                    &stroke,
                    Transform::identity(),
                    None,
                );
            };
            draw(
                &ingress,
                if active { accent } else { line },
                confirmed,
                !active,
                self.routes.iter().any(highlight),
            );
            for i in 0..2 {
                let mut lane = self.routes.iter().filter(|r| r.lane == i);
                if lane.clone().next().is_some() {
                    draw(
                        &dispatch[i],
                        tones[i],
                        lane.clone().any(|r| r.dc.is_some()),
                        false,
                        lane.any(highlight),
                    );
                }
            }
            for (route, path) in &out {
                draw(path, tones[route.lane], true, false, highlight(route));
            }
            self.pulses.retain(|p| {
                let mut segments: Vec<&[Point]> = vec![&ingress, &dispatch[p.route.lane]];
                if let Some(last) = out.get(&p.route) {
                    segments.push(last);
                }
                if p.reverse {
                    segments.reverse();
                }
                let confirmed = p.route.dc.is_some();
                let mut dist = (t - p.start) * if confirmed { 310. } else { 180. };
                if dist < 0. {
                    return true;
                }
                for points in segments {
                    let len = points.windows(2).map(distance).sum::<f32>();
                    if dist > len {
                        dist -= len;
                        continue;
                    }
                    let tail = (if confirmed { 15. } else { 8. }) * p.size;
                    let beam = [0., 1., 2., 3.].map(|i| {
                        let d = (dist - tail + i * tail / 3.).max(0.);
                        at(points, if p.reverse { len - d } else { d })
                    });
                    let color = tones[usize::from(p.reverse)];
                    let path = path(&beam, x_scale, unit);
                    for (width, alpha) in if confirmed {
                        [(5., 51), (1.8, 232)]
                    } else {
                        [(3., 23), (1.2, 107)]
                    } {
                        let stroke = Stroke {
                            width: width * unit * p.size,
                            line_cap: LineCap::Round,
                            ..Default::default()
                        };
                        map.stroke_path(
                            &path,
                            &ink(color, alpha),
                            &stroke,
                            Transform::identity(),
                            None,
                        );
                    }
                    let mut dot = PathBuilder::new();
                    dot.push_circle(beam[3].0 * x_scale, beam[3].1 * unit, 2.1 * p.size * unit);
                    fill(map, dot, &ink(color, if confirmed { 245 } else { 135 }));
                    return true;
                }
                false
            });
        }))
    }
}

fn path(points: &[Point], sx: f32, sy: f32) -> tiny_skia::Path {
    let mut path = PathBuilder::new();
    path.move_to(points[0].0 * sx, points[0].1 * sy);
    for &(x, y) in &points[1..] {
        path.line_to(x * sx, y * sy);
    }
    path.finish().unwrap()
}

fn distance(pair: &[Point]) -> f32 {
    (pair[1].0 - pair[0].0).hypot(pair[1].1 - pair[0].1)
}

fn at(points: &[Point], mut dist: f32) -> Point {
    for pair in points.windows(2) {
        let length = distance(pair);
        if dist <= length {
            let frac = dist / length.max(f32::EPSILON);
            return (
                pair[0].0 + frac * (pair[1].0 - pair[0].0),
                pair[0].1 + frac * (pair[1].1 - pair[0].1),
            );
        }
        dist -= length;
    }
    *points.last().unwrap()
}

// Одна геометрия для контура и для движения вдоль кривой Безье.
fn curve((x, y): Point, (end, row): Point, handle: f32) -> Vec<Point> {
    (0..=32)
        .map(|i| {
            let t = i as f32 / 32.;
            let u = 1. - t;
            let f = t * t * (3. - 2. * t);
            (
                x + (end - x) * f + 3. * u * t * (u - t) * handle,
                y + (row - y) * f,
            )
        })
        .collect()
}

fn branch(l: Layout, i: usize, x_scale: f32) -> Vec<Point> {
    let i = i as f32;
    if !l.small {
        return curve((282. + 158. * 0.42, 142.), (430., 113. + 98. * i), 46.);
    }
    let (bus, branch, turn, y) = (165. - i * 3., 198. + i * 2., 11. - i * 2., 266. + 88. * i);
    let start = 258. - 126. * 0.39 * l.unit() / x_scale;
    vec![
        (start, 99. + 4. * i),
        (bus, 99. + 4. * i),
        (bus, branch),
        (turn, branch),
        (turn, y),
        (16., y),
    ]
}

fn outgoing(small: bool, lane: usize, dc: usize) -> Vec<Point> {
    let (i, dc) = (lane as f32, dc as f32);
    if !small {
        return curve((716., 113. + 98. * i), (792., 65. + 52. * dc), 42.);
    }
    let (bus, y, end) = (355. - 3. * i, 266. + 88. * i, 481.5 + 29. * dc);
    vec![(344., y), (bus, y), (bus, end), (344., end)]
}

#[cfg(test)]
mod tests {
    use super::*;
    use engine::{Snapshot, TelegramRuntime, TelegramSession};
    #[test]
    fn only_a_confirmed_reply_reaches_dc_and_counters_emit_once() {
        let mut s = Snapshot {
            telegram_cf: true,
            ..Default::default()
        };
        s.telegram_activity.runtime = Some(TelegramRuntime {
            active_sessions: vec![TelegramSession {
                id: 1,
                dc: 203,
                transport: "HTTP/2".into(),
                connected: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        let mut links = Links::default();
        links.update(&s, true, 0.);
        assert_eq!(links.pulses.len(), 1);
        assert!(links.pulses[0].route.dc.is_none());
        s.telegram_activity
            .runtime
            .as_mut()
            .unwrap()
            .active_sessions[0]
            .first_response_ms = Some(37);
        links.update(&s, true, 1.);
        assert_eq!(links.pulses.len(), 2);
        assert!(
            links
                .pulses
                .iter()
                .all(|p| p.route.dc == Some(1) && p.route.lane == 1)
        );
        links.pulses.clear();
        let session = &mut s
            .telegram_activity
            .runtime
            .as_mut()
            .unwrap()
            .active_sessions[0];
        session.bytes_from_clients = 512;
        session.bytes_from_upstreams = 4096;
        links.update(&s, true, 2.);
        links.update(&s, true, 3.);
        assert_eq!(links.pulses.iter().filter(|p| p.reverse).count(), 4);
        assert_eq!(links.pulses.iter().filter(|p| !p.reverse).count(), 3);
        links.update(&s, false, 4.);
        assert!(links.pulses.is_empty());
        links.update(&s, true, 5.);
        assert!(links.pulses.is_empty());
        assert!(links.active());
        s.telegram_activity.runtime = None;
        links.update(&s, true, 6.);
        assert!(!links.active());
    }
}
