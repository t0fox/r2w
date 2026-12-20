//! Небольшие растровые слои панели. Построение графиков не зависит от частоты анимации.
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
type Color = [u8; 3];
fn colors(light: bool) -> [Color; 3] {
    if light {
        [[18, 109, 116], [135, 78, 24], [214, 224, 227]]
    } else {
        [[127, 208, 212], [215, 164, 91], [37, 48, 57]]
    }
}
mod plot;
pub mod telegram;
pub mod wave;
pub use plot::{Plot, Series, ceiling};
