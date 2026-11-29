//! Иконка-светофор (Вариант B): сплошная цветная плитка 30×30 с максимально крупными цифрами 4×7 (читается с 2 м и
//! на 16×16 трее); при предупреждении «Мир без Happ» (зелёный офис) — янтарная нижняя треть; во время проверки —
//! синяя точка с обводкой в правом верхнем углу.
#![allow(clippy::needless_range_loop, clippy::too_many_arguments)]

use crate::score::{Badge, Color};

pub const SIZE: u32 = 32;

type Rgba = [u8; 4];

pub fn color_rgba(c: Color) -> Rgba {
    match c {
        Color::Green => [0x1f, 0xa8, 0x4a, 0xff],
        Color::Yellow => [0xd9, 0x8a, 0x00, 0xff],
        Color::Red => [0xd9, 0x2d, 0x2d, 0xff],
        Color::Gray => GRAY,
    }
}
const GRAY: Rgba = [0x66, 0x6e, 0x7a, 0xff];
const WHITE: Rgba = [0xff, 0xff, 0xff, 0xff];
const DARK: Rgba = [0x18, 0x20, 0x2b, 0xff];
const BLUE: Rgba = [0x2f, 0x7c, 0xf6, 0xff];
const AMBER: Rgba = [0xe8, 0x9c, 0x00, 0xff];

/// Холст 32×32 RGBA.
pub struct Canvas {
    pub px: Vec<u8>,
}

impl Canvas {
    fn new() -> Self {
        Self {
            px: vec![0; (SIZE * SIZE * 4) as usize],
        }
    }

    fn blend(&mut self, x: i32, y: i32, c: Rgba, a: f32) {
        if x < 0 || y < 0 || x >= SIZE as i32 || y >= SIZE as i32 || a <= 0.0 {
            return;
        }
        let i = ((y as u32 * SIZE + x as u32) * 4) as usize;
        let a = a.clamp(0.0, 1.0) * c[3] as f32 / 255.0;
        let da = self.px[i + 3] as f32 / 255.0;
        let oa = a + da * (1.0 - a);
        for k in 0..3 {
            let v = (c[k] as f32 * a + self.px[i + k] as f32 * da * (1.0 - a)) / oa.max(1e-6);
            self.px[i + k] = v.round() as u8;
        }
        self.px[i + 3] = (oa * 255.0).round() as u8;
    }

    fn rect(&mut self, x0: i32, y0: i32, w: i32, h: i32, c: Rgba) {
        for y in y0..y0 + h {
            for x in x0..x0 + w {
                self.blend(x, y, c, 1.0);
            }
        }
    }

    /// Скруглённый прямоугольник с мягким краем.
    fn round_rect(&mut self, x0: f32, y0: f32, w: f32, h: f32, r: f32, c: Rgba) {
        let r = r.min(w * 0.5).min(h * 0.5);
        let (x_min, x_max) = (x0 + r, (x0 + w - r).max(x0 + r));
        let (y_min, y_max) = (y0 + r, (y0 + h - r).max(y0 + r));
        for y in 0..SIZE as i32 {
            for x in 0..SIZE as i32 {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let cx = px.clamp(x_min, x_max);
                let cy = py.clamp(y_min, y_max);
                let d = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
                self.blend(x, y, c, r - d + 0.5);
            }
        }
    }

    fn ring_arc(
        &mut self,
        cx: f32,
        cy: f32,
        r: f32,
        width: f32,
        from_deg: f32,
        to_deg: f32,
        c: Rgba,
    ) {
        for y in 0..SIZE as i32 {
            for x in 0..SIZE as i32 {
                let (dx, dy) = (x as f32 + 0.5 - cx, y as f32 + 0.5 - cy);
                let d = (dx * dx + dy * dy).sqrt();
                let ang = dy.atan2(dx).to_degrees().rem_euclid(360.0);
                if ang >= from_deg && ang <= to_deg {
                    self.blend(x, y, c, width / 2.0 - (d - r).abs() + 0.5);
                }
            }
        }
    }

    /// Крупный глиф 4×7 с независимым масштабом по X и Y.
    fn glyph_big(&mut self, ch: char, x0: i32, y0: i32, sx: i32, sy: i32, c: Rgba) {
        let rows = glyph_rows_4x7(ch);
        for (ry, row) in rows.iter().enumerate() {
            for rx in 0..4 {
                if row & (0b1000 >> rx) != 0 {
                    self.rect(x0 + rx * sx, y0 + ry as i32 * sy, sx, sy, c);
                }
            }
        }
    }
}

fn glyph_rows_4x7(ch: char) -> [u8; 7] {
    match ch {
        '0' => [0b0110, 0b1001, 0b1001, 0b1001, 0b1001, 0b1001, 0b0110],
        '1' => [0b0010, 0b0110, 0b1010, 0b0010, 0b0010, 0b0010, 0b1111],
        '2' => [0b0110, 0b1001, 0b0001, 0b0010, 0b0100, 0b1000, 0b1111],
        '3' => [0b1110, 0b0001, 0b0001, 0b0110, 0b0001, 0b0001, 0b1110],
        '4' => [0b1001, 0b1001, 0b1001, 0b1111, 0b0001, 0b0001, 0b0001],
        '5' => [0b1111, 0b1000, 0b1110, 0b0001, 0b0001, 0b1001, 0b0110],
        '6' => [0b0110, 0b1000, 0b1110, 0b1001, 0b1001, 0b1001, 0b0110],
        '7' => [0b1111, 0b0001, 0b0010, 0b0010, 0b0100, 0b0100, 0b0100],
        '8' => [0b0110, 0b1001, 0b1001, 0b0110, 0b1001, 0b1001, 0b0110],
        '9' => [0b0110, 0b1001, 0b1001, 0b0111, 0b0001, 0b0001, 0b0110],
        '!' => [0b0110, 0b0110, 0b0110, 0b0110, 0b0110, 0b0000, 0b0110],
        'x' => [0b1001, 0b1001, 0b0110, 0b0110, 0b0110, 0b1001, 0b1001],
        '?' => [0b0110, 0b1001, 0b0001, 0b0010, 0b0100, 0b0000, 0b0100],
        '|' => [0b1001, 0b1001, 0b1001, 0b1001, 0b1001, 0b1001, 0b1001],
        '-' => [0b0000, 0b0000, 0b0000, 0b1111, 0b0000, 0b0000, 0b0000],
        _ => [0; 7],
    }
}

/// Готовая иконка RGBA 32×32 (Вариант B — сплошная цветная плитка с крупной цифрой).
pub fn render(badge: Badge, color: Color, checking: bool) -> Vec<u8> {
    render_full(badge, color, checking, false)
}

/// То же, с флагом предупреждения по «Миру» (в РФ: офис зелёный, но Мир без Happ — янтарная нижняя треть).
pub fn render_full(badge: Badge, color: Color, checking: bool, world_warn: bool) -> Vec<u8> {
    let mut c = Canvas::new();
    let col = match badge {
        Badge::Unknown | Badge::Captive | Badge::Paused | Badge::NoInternet => GRAY,
        _ => color_rgba(color),
    };
    // Сплошная цветная плитка 30×30 (скругление 7 px)
    c.round_rect(1.0, 1.0, 30.0, 30.0, 7.0, col);
    let show_world_band = world_warn && matches!(badge, Badge::Score(_)) && color == Color::Green;
    if show_world_band {
        c.round_rect(1.0, 22.0, 30.0, 9.0, 4.0, AMBER);
    }

    match badge {
        Badge::Score(n) => {
            let text = format!("{:02}", n.clamp(1, 99));
            let (sx, sy, y0) = if show_world_band {
                (3, 2, 4)
            } else {
                (3, 3, 6)
            };
            let w = 4 * sx * 2 + 2;
            let x0 = (SIZE as i32 - w) / 2;
            let mut x = x0;
            for ch in text.chars() {
                c.glyph_big(ch, x, y0, sx, sy, WHITE);
                x += 4 * sx + 2;
            }
        }
        Badge::WeakInternet(bars) => {
            let (cx, cy) = (16.0, 23.0);
            c.round_rect(cx - 2.2, cy - 2.2, 4.4, 4.4, 2.2, WHITE);
            if bars >= 2 {
                c.ring_arc(cx, cy, 6.2, 2.6, 220.0, 320.0, WHITE);
            }
            if bars >= 3 {
                c.ring_arc(cx, cy, 11.2, 2.6, 222.0, 318.0, WHITE);
            }
        }
        Badge::Unknown => {
            c.glyph_big('-', 10, 6, 3, 3, WHITE);
        }
        _ => {
            let ch = match badge {
                Badge::NoVpn => '!',
                Badge::Captive => '?',
                Badge::Paused => '|',
                _ => 'x',
            };
            c.glyph_big(ch, 10, 6, 3, 3, WHITE);
        }
    }
    if checking {
        // синяя точка «идёт проверка» с тёмной обводкой в правом верхнем углу
        c.round_rect(22.0, 1.0, 9.0, 9.0, 4.5, DARK);
        c.round_rect(23.5, 2.5, 6.0, 6.0, 3.0, BLUE);
    }
    c.px
}

/// RGBA 32×32 → `.ico` (PNG внутри) — фавикон окна в браузере, тот же, что иконка в трее (v0.6).
pub fn to_ico(px: &[u8]) -> Vec<u8> {
    let img = ico::IconImage::from_rgba_data(SIZE, SIZE, px.to_vec());
    let mut dir = ico::IconDir::new(ico::ResourceType::Icon);
    if let Ok(e) = ico::IconDirEntry::encode(&img) {
        dir.add_entry(e);
    }
    let mut out = Vec::new();
    let _ = dir.write(&mut out);
    out
}

/// RGBA → PPM (для предпросмотра иконок в тестах и отладке).
pub fn to_ppm(px: &[u8]) -> Vec<u8> {
    let mut out = format!("P6 {SIZE} {SIZE} 255\n").into_bytes();
    for p in px.chunks(4) {
        let a = p[3] as u32;
        for k in 0..3 {
            out.push(((p[k] as u32 * a + 255 * (255 - a)) / 255) as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_all_badges() {
        for (b, c) in [
            (Badge::Score(7), Color::Green),
            (Badge::Score(99), Color::Yellow),
            (Badge::NoVpn, Color::Red),
            (Badge::WeakInternet(2), Color::Yellow),
            (Badge::Unknown, Color::Red),
            (Badge::NoInternet, Color::Gray),
            (Badge::Captive, Color::Gray),
            (Badge::Paused, Color::Gray),
        ] {
            let px = render(b, c, false);
            assert_eq!(px.len(), (SIZE * SIZE * 4) as usize);
            assert!(px.chunks(4).any(|p| p[3] > 0));
        }
        // Вариант с янтарной полосой «Мир без Happ»
        let w = render_full(Badge::Score(92), Color::Green, true, true);
        assert_eq!(w.len(), (SIZE * SIZE * 4) as usize);
        assert!(w.chunks(4).any(|p| p == AMBER));
        assert_eq!(
            render(Badge::Unknown, Color::Red, true).len(),
            (SIZE * SIZE * 4) as usize
        );
    }
}
