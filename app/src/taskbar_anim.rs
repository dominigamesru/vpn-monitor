//! Новогодняя микро-анимация прямо над панелью задач Windows (у часов) при значительном изменении качества VPN.
//!
//! Работает без второго WebView2 (0 МБ RAM в простое): на ~5,5 с создаёт прозрачное окно-оверлей
//! (`WS_EX_LAYERED | WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TRANSPARENT`) через
//! `UpdateLayeredWindow` ровно по верхней кромке панели задач (`SPI_GETWORKAREA`). Фокус не забирает, клики
//! пропускает сквозь себя, в полноэкранных играх/презентациях автоматически не показывается (`SHQueryUserNotificationState`).

use crate::score::Color;
use std::f32::consts::TAU;

pub const W: usize = 280;
pub const H: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnimKind {
    /// Статус стал зелёным / восстановился — Дед Мороз с оленем проносятся на санях.
    Ride,
    /// Качество заметно просело (жёлтый / −25 баллов) — Дед Мороз шагает с тяжёлой ёлкой.
    Tree,
    /// VPN упал / красный статус — Дед Мороз чинит сани гаечным ключом с искорками.
    Fix,
}

impl AnimKind {
    pub fn from_str_opt(s: Option<&str>) -> Self {
        match s {
            Some("fix") => Self::Fix,
            Some("tree") => Self::Tree,
            _ => Self::Ride,
        }
    }
}

/// Решает, нужно ли запускать сценку над таскбаром при переходе от прошлого снимка к новому.
pub fn decide_kind(
    prev_color: Color,
    prev_score: Option<u32>,
    cur_color: Color,
    cur_score: Option<u32>,
) -> Option<AnimKind> {
    if prev_color == Color::Gray || cur_color == Color::Gray {
        return None;
    }
    if prev_color != Color::Green && cur_color == Color::Green {
        return Some(AnimKind::Ride);
    }
    if prev_color != Color::Red && cur_color == Color::Red {
        return Some(AnimKind::Fix);
    }
    if prev_color == Color::Green && cur_color == Color::Yellow {
        return Some(AnimKind::Tree);
    }
    if let (Some(p), Some(c)) = (prev_score, cur_score) {
        if c >= p + 25 && cur_color == Color::Green {
            return Some(AnimKind::Ride);
        }
        if p >= c + 25 {
            return Some(if cur_color == Color::Red {
                AnimKind::Fix
            } else {
                AnimKind::Tree
            });
        }
    }
    None
}

/// Запускает анимацию в отдельном потоке (не блокирует UI). На не-Windows — no-op.
pub fn play(kind: AnimKind, force: bool) {
    #[cfg(windows)]
    win::spawn_play(kind, force);
    #[cfg(not(windows))]
    {
        let _ = (kind, force);
    }
}

/// 32-битный BGRA премультиплицированный буфер для `UpdateLayeredWindow` (top-down).
struct Canvas {
    w: usize,
    h: usize,
    /// Храним в не-премультиплицированном RGBA float-совместимом виде, при отдаче переводим в премультиплицированный BGRA.
    rgba: Vec<u8>,
}

impl Canvas {
    fn new(w: usize, h: usize) -> Self {
        Self {
            w,
            h,
            rgba: vec![0; w * h * 4],
        }
    }

    fn blend(&mut self, x: i32, y: i32, c: [u8; 4], cov: f32) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 || cov <= 0.001 {
            return;
        }
        let a = (c[3] as f32 / 255.0) * cov.clamp(0.0, 1.0);
        if a <= 0.001 {
            return;
        }
        let i = (y as usize * self.w + x as usize) * 4;
        let da = self.rgba[i + 3] as f32 / 255.0;
        let out_a = a + da * (1.0 - a);
        if out_a <= 0.001 {
            return;
        }
        for (k, &sc_u8) in c.iter().enumerate().take(3) {
            let sc = sc_u8 as f32;
            let dc = self.rgba[i + k] as f32;
            let v = (sc * a + dc * da * (1.0 - a)) / out_a;
            self.rgba[i + k] = v.round().clamp(0.0, 255.0) as u8;
        }
        self.rgba[i + 3] = (out_a * 255.0).round().clamp(0.0, 255.0) as u8;
    }

    fn circle(&mut self, cx: f32, cy: f32, r: f32, c: [u8; 4]) {
        let x0 = (cx - r - 1.5).floor() as i32;
        let x1 = (cx + r + 1.5).ceil() as i32;
        let y0 = (cy - r - 1.5).floor() as i32;
        let y1 = (cy + r + 1.5).ceil() as i32;
        for y in y0..=y1 {
            for x in x0..=x1 {
                let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
                let cov = (r + 0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(x, y, c, cov);
                }
            }
        }
    }

    fn ellipse(&mut self, cx: f32, cy: f32, rx: f32, ry: f32, c: [u8; 4]) {
        if rx <= 0.2 || ry <= 0.2 {
            return;
        }
        let x0 = (cx - rx - 1.5).floor() as i32;
        let x1 = (cx + rx + 1.5).ceil() as i32;
        let y0 = (cy - ry - 1.5).floor() as i32;
        let y1 = (cy + ry + 1.5).ceil() as i32;
        let scale = rx.min(ry);
        for y in y0..=y1 {
            for x in x0..=x1 {
                let dx = (x as f32 + 0.5 - cx) / rx;
                let dy = (y as f32 + 0.5 - cy) / ry;
                let d = (dx * dx + dy * dy).sqrt();
                let cov = ((1.0 - d) * scale + 0.5).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(x, y, c, cov);
                }
            }
        }
    }

    fn round_rect(&mut self, x0: f32, y0: f32, w: f32, h: f32, r: f32, c: [u8; 4]) {
        let r = r.min(w * 0.5).min(h * 0.5).max(0.0);
        let ix0 = (x0 - 1.0).floor() as i32;
        let ix1 = (x0 + w + 1.0).ceil() as i32;
        let iy0 = (y0 - 1.0).floor() as i32;
        let iy1 = (y0 + h + 1.0).ceil() as i32;
        let x_max = (x0 + w - r).max(x0 + r);
        let y_max = (y0 + h - r).max(y0 + r);
        for y in iy0..=iy1 {
            for x in ix0..=ix1 {
                let px = x as f32 + 0.5;
                let py = y as f32 + 0.5;
                let nx = px.clamp(x0 + r, x_max);
                let ny = py.clamp(y0 + r, y_max);
                let d = ((px - nx).powi(2) + (py - ny).powi(2)).sqrt();
                let cov = (r + 0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(x, y, c, cov);
                }
            }
        }
    }

    fn line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thick: f32, c: [u8; 4]) {
        let r = thick * 0.5;
        let min_x = (x0.min(x1) - r - 1.5).floor() as i32;
        let max_x = (x0.max(x1) + r + 1.5).ceil() as i32;
        let min_y = (y0.min(y1) - r - 1.5).floor() as i32;
        let max_y = (y0.max(y1) + r + 1.5).ceil() as i32;
        let dx = x1 - x0;
        let dy = y1 - y0;
        let len2 = dx * dx + dy * dy;
        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let px = x as f32 + 0.5;
                let py = y as f32 + 0.5;
                let t = if len2 > 0.0001 {
                    (((px - x0) * dx + (py - y0) * dy) / len2).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let d = ((px - (x0 + t * dx)).powi(2) + (py - (y0 + t * dy)).powi(2)).sqrt();
                let cov = (r + 0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.blend(x, y, c, cov);
                }
            }
        }
    }

    fn triangle(&mut self, p0: (f32, f32), p1: (f32, f32), p2: (f32, f32), c: [u8; 4]) {
        let min_x = p0.0.min(p1.0).min(p2.0).floor() as i32 - 1;
        let max_x = p0.0.max(p1.0).max(p2.0).ceil() as i32 + 1;
        let min_y = p0.1.min(p1.1).min(p2.1).floor() as i32 - 1;
        let max_y = p0.1.max(p1.1).max(p2.1).ceil() as i32 + 1;
        let edge = |a: (f32, f32), b: (f32, f32), p: (f32, f32)| -> f32 {
            (p.0 - a.0) * (b.1 - a.1) - (p.1 - a.1) * (b.0 - a.0)
        };
        let area = edge(p0, p1, p2);
        if area.abs() < 0.01 {
            return;
        }
        let sgn = area.signum();
        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let p = (x as f32 + 0.5, y as f32 + 0.5);
                if edge(p0, p1, p) * sgn >= -0.2
                    && edge(p1, p2, p) * sgn >= -0.2
                    && edge(p2, p0, p) * sgn >= -0.2
                {
                    self.blend(x, y, c, 1.0);
                }
            }
        }
    }

    fn to_premultiplied_bgra(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.rgba.len()];
        for i in (0..self.rgba.len()).step_by(4) {
            let r = self.rgba[i] as u32;
            let g = self.rgba[i + 1] as u32;
            let b = self.rgba[i + 2] as u32;
            let a = self.rgba[i + 3] as u32;
            out[i] = ((b * a + 127) / 255) as u8;
            out[i + 1] = ((g * a + 127) / 255) as u8;
            out[i + 2] = ((r * a + 127) / 255) as u8;
            out[i + 3] = a as u8;
        }
        out
    }
}

const RED: [u8; 4] = [214, 59, 51, 255];
const DARK_RED: [u8; 4] = [168, 38, 32, 255];
const WHITE: [u8; 4] = [250, 252, 255, 255];
const SKIN: [u8; 4] = [255, 215, 186, 255];
const GOLD: [u8; 4] = [242, 193, 78, 255];
const DARK: [u8; 4] = [28, 36, 48, 255];
const GREEN: [u8; 4] = [31, 157, 85, 255];
const DARK_GREEN: [u8; 4] = [22, 126, 67, 255];
const BROWN: [u8; 4] = [156, 98, 54, 255];
const DARK_BROWN: [u8; 4] = [110, 66, 36, 255];
const BLUE: [u8; 4] = [47, 91, 234, 255];
const STEEL: [u8; 4] = [180, 194, 212, 255];
const SNOW: [u8; 4] = [232, 243, 255, 225];
const SHADOW: [u8; 4] = [15, 23, 35, 90];

fn draw_santa(cv: &mut Canvas, cx: f32, cy: f32, step: f32) {
    // тень на кромке таскбара
    cv.ellipse(cx, cy + 25.0, 9.0, 2.5, SHADOW);
    // сапожки
    cv.round_rect(cx - 5.5 + step, cy + 20.0, 4.5, 5.0, 1.5, DARK);
    cv.round_rect(cx + 1.0 - step, cy + 20.0, 4.5, 5.0, 1.5, DARK);
    // шуба
    cv.round_rect(cx - 7.0, cy + 7.0, 14.0, 14.5, 4.5, RED);
    // белая окантовка внизу шубы
    cv.round_rect(cx - 7.5, cy + 19.0, 15.0, 2.8, 1.2, WHITE);
    // ремень и пряжка
    cv.round_rect(cx - 7.0, cy + 13.5, 14.0, 2.4, 0.5, DARK);
    cv.round_rect(cx - 1.8, cy + 13.2, 3.6, 3.0, 0.6, GOLD);
    // лицо и борода
    cv.circle(cx, cy + 3.5, 5.0, SKIN);
    cv.circle(cx, cy + 6.5, 4.6, WHITE);
    cv.circle(cx - 2.3, cy + 5.8, 2.8, WHITE);
    cv.circle(cx + 2.3, cy + 5.8, 2.8, WHITE);
    // глазки
    cv.circle(cx - 1.8, cy + 2.5, 0.85, DARK);
    cv.circle(cx + 1.8, cy + 2.5, 0.85, DARK);
    // колпак с опушкой и помпоном
    cv.triangle(
        (cx - 5.5, cy + 0.5),
        (cx + 5.5, cy + 0.5),
        (cx + 1.5, cy - 7.5),
        RED,
    );
    cv.round_rect(cx - 6.0, cy - 0.8, 12.0, 2.4, 1.1, WHITE);
    cv.circle(cx + 2.4, cy - 7.5, 2.1, WHITE);
}

fn draw_pine(cv: &mut Canvas, cx: f32, cy: f32, scale: f32) {
    let s = scale;
    cv.round_rect(
        cx - 2.5 * s,
        cy + 22.0 * s,
        5.0 * s,
        6.0 * s,
        1.0,
        DARK_BROWN,
    );
    cv.triangle(
        (cx, cy),
        (cx - 12.0 * s, cy + 13.0 * s),
        (cx + 12.0 * s, cy + 13.0 * s),
        GREEN,
    );
    cv.triangle(
        (cx, cy + 7.0 * s),
        (cx - 14.0 * s, cy + 23.0 * s),
        (cx + 14.0 * s, cy + 23.0 * s),
        DARK_GREEN,
    );
    // огоньки и звезда
    cv.circle(cx, cy, 2.0 * s, GOLD);
    cv.circle(cx - 4.0 * s, cy + 11.0 * s, 1.7 * s, GOLD);
    cv.circle(cx + 4.5 * s, cy + 16.5 * s, 1.7 * s, RED);
    cv.circle(cx - 5.0 * s, cy + 19.0 * s, 1.6 * s, BLUE);
}

fn draw_sleigh(cv: &mut Canvas, cx: f32, cy: f32, tilt: f32) {
    // полозья
    cv.line(
        cx - 22.0,
        cy + 14.0 + tilt,
        cx + 22.0,
        cy + 14.0 - tilt,
        2.6,
        GOLD,
    );
    cv.line(
        cx - 22.0,
        cy + 14.0 + tilt,
        cx - 27.0,
        cy + 8.0 + tilt,
        2.4,
        GOLD,
    );
    cv.line(cx - 12.0, cy + 14.0, cx - 12.0, cy + 9.0, 2.0, GOLD);
    cv.line(cx + 12.0, cy + 14.0, cx + 12.0, cy + 9.0, 2.0, GOLD);
    // корпус саней
    cv.round_rect(cx - 18.0, cy + 1.0, 36.0, 10.0, 3.5, DARK_RED);
    cv.round_rect(cx - 16.0, cy + 2.0, 32.0, 7.0, 2.5, RED);
    // подарок сзади
    cv.round_rect(cx + 6.0, cy - 7.0, 10.0, 9.0, 1.8, BLUE);
    cv.round_rect(cx + 10.2, cy - 7.0, 1.8, 9.0, 0.4, GOLD);
    cv.round_rect(cx + 6.0, cy - 3.2, 10.0, 1.8, 0.4, GOLD);
}

fn draw_reindeer(cv: &mut Canvas, cx: f32, cy: f32, gallop: f32, facing_left: bool) {
    let dir = if facing_left { -1.0 } else { 1.0 };
    cv.ellipse(cx, cy + 14.0, 11.0, 2.5, SHADOW);
    // ноги
    cv.line(
        cx - 6.0,
        cy + 5.0,
        cx - 8.0 + gallop,
        cy + 13.5,
        2.4,
        DARK_BROWN,
    );
    cv.line(
        cx - 2.0,
        cy + 5.0,
        cx - 1.0 - gallop,
        cy + 13.5,
        2.4,
        DARK_BROWN,
    );
    cv.line(
        cx + 4.0,
        cy + 5.0,
        cx + 6.0 - gallop,
        cy + 13.5,
        2.4,
        DARK_BROWN,
    );
    cv.line(
        cx + 7.0,
        cy + 5.0,
        cx + 9.0 + gallop,
        cy + 13.5,
        2.4,
        DARK_BROWN,
    );
    // тело
    cv.ellipse(cx, cy + 2.0, 10.5, 5.5, BROWN);
    // шея и голова
    let hx = cx + dir * 11.0;
    let hy = cy - 6.0;
    cv.line(cx + dir * 6.0, cy, hx, hy + 2.0, 4.5, BROWN);
    cv.circle(hx, hy, 4.4, BROWN);
    // красный нос Рудольфа!
    cv.circle(hx + dir * 4.5, hy + 0.5, 1.8, RED);
    // рога
    cv.line(
        hx - dir * 1.0,
        hy - 3.5,
        hx - dir * 2.0,
        hy - 10.5,
        1.5,
        DARK_BROWN,
    );
    cv.line(
        hx - dir * 1.5,
        hy - 7.0,
        hx + dir * 1.5,
        hy - 9.0,
        1.3,
        DARK_BROWN,
    );
    cv.line(
        hx + dir * 1.5,
        hy - 3.5,
        hx + dir * 3.0,
        hy - 10.0,
        1.5,
        DARK_BROWN,
    );
}

fn draw_snowflakes(cv: &mut Canvas, t: f32, count: usize) {
    for i in 0..count {
        let seed = i as f32 * 0.371;
        let x = ((seed * 410.0 - t * 90.0).rem_euclid(W as f32 + 20.0)) - 10.0;
        let y = ((seed * 190.0 + t * 140.0).rem_euclid(H as f32 + 8.0)) - 4.0;
        cv.circle(x, y, if i % 2 == 0 { 1.8 } else { 1.3 }, SNOW);
    }
}

/// Рендерит один кадр (`t` ∈ `0.0..=1.0`) в 32-битный премультиплицированный BGRA-буфер размером `W×H×4`.
pub fn render_frame(kind: AnimKind, t: f32) -> Vec<u8> {
    let mut cv = Canvas::new(W, H);
    draw_snowflakes(&mut cv, t, 10);

    match kind {
        AnimKind::Ride => {
            // Сани с оленем проносятся справа налево по верхней кромке таскбара
            let x = (W as f32 + 40.0) - t * (W as f32 + 170.0);
            let hop = (t * 14.0 * TAU).sin().abs() * 3.2;
            let gallop = (t * 14.0 * TAU).sin() * 4.0;
            // золотой след искр за санями
            for k in 1..=5 {
                let sx = x + 38.0 + k as f32 * 11.0;
                let sy = 44.0 + ((t * 20.0 + k as f32).sin() * 5.0);
                let a = (220 - k * 36).max(30) as u8;
                cv.circle(sx, sy, 2.2 - k as f32 * 0.25, [242, 193, 78, a]);
            }
            // упряжь
            cv.line(
                x - 16.0,
                44.0 - hop * 0.6,
                x + 22.0,
                46.0 - hop * 0.4,
                1.5,
                GOLD,
            );
            // олень бежит впереди (слева)
            draw_reindeer(&mut cv, x - 26.0, 43.0 - hop, gallop, true);
            // сани + Дед Мороз
            draw_santa(&mut cv, x + 26.0, 24.0 - hop * 0.5, 0.0);
            draw_sleigh(&mut cv, x + 32.0, 42.0 - hop * 0.5, 0.0);
        }
        AnimKind::Tree => {
            // Дед Мороз шагает с пушистой ёлкой по кромке таскбара справа налево и останавливается у ёлки
            let x = (W as f32 - 36.0) - (t * 1.15).min(1.0) * (W as f32 - 120.0);
            let step = (t * 10.0 * TAU).sin() * 3.0;
            let bob = (t * 10.0 * TAU).cos().abs() * 1.8;
            draw_pine(&mut cv, x + 16.0, 14.0 - bob, 0.92);
            draw_santa(&mut cv, x, 33.0 - bob, step);
        }
        AnimKind::Fix => {
            // Сани слегка наклонены, Дед Мороз рядом с гаечным ключом, летят искры, олень смотрит
            let bx = 138.0;
            draw_pine(&mut cv, 238.0, 24.0, 1.05);
            draw_reindeer(&mut cv, 64.0, 44.0, 0.0, false);
            draw_sleigh(&mut cv, bx - 16.0, 43.0, 3.2);
            draw_santa(&mut cv, bx + 26.0, 33.0, 0.0);
            // рука с гаечным ключом качается вверх-вниз
            let swing = (t * 9.0 * TAU).sin();
            let wx = bx + 8.0;
            let wy = 42.0 + swing * 6.5;
            cv.line(bx + 21.0, 45.0, wx, wy, 3.0, STEEL);
            cv.circle(wx - 2.0, wy - 1.0, 3.8, STEEL);
            cv.circle(wx - 2.0, wy - 1.0, 1.6, [0, 0, 0, 0]);
            // золотые искорки при ударе ключа вниз
            if swing > 0.25 {
                let sp = (swing - 0.25) / 0.75;
                let a = (sp * 255.0) as u8;
                cv.line(
                    bx + 1.0,
                    49.0,
                    bx - 5.0,
                    44.0 - sp * 5.0,
                    1.6,
                    [242, 193, 78, a],
                );
                cv.line(
                    bx + 3.0,
                    48.0,
                    bx + 9.0,
                    42.0 - sp * 4.0,
                    1.6,
                    [255, 224, 120, a],
                );
                cv.circle(bx + 2.0, 49.0, 2.4, [255, 238, 160, a]);
            }
        }
    }

    cv.to_premultiplied_bgra()
}

#[cfg(windows)]
mod win {
    use super::{AnimKind, H, W, render_frame};
    use std::sync::Once;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, SIZE, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        AC_SRC_ALPHA, AC_SRC_OVER, BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BLENDFUNCTION,
        CreateCompatibleDC, CreateDIBSection, DIB_RGB_COLORS, DeleteDC, DeleteObject, GetDC,
        ReleaseDC, SelectObject,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{QUNS_ACCEPTS_NOTIFICATIONS, SHQueryUserNotificationState};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, MSG, PM_REMOVE,
        PeekMessageW, RegisterClassW, SPI_GETWORKAREA, SW_SHOWNOACTIVATE, ShowWindow,
        SystemParametersInfoW, TranslateMessage, ULW_ALPHA, UpdateLayeredWindow, WNDCLASSW,
        WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST, WS_EX_TRANSPARENT,
        WS_POPUP,
    };

    static RUNNING: AtomicBool = AtomicBool::new(false);
    static CLASS_ONCE: Once = Once::new();

    struct RunGuard;
    impl Drop for RunGuard {
        fn drop(&mut self) {
            RUNNING.store(false, Ordering::SeqCst);
        }
    }

    fn accepts_overlay() -> bool {
        unsafe {
            let mut state = 0i32;
            if SHQueryUserNotificationState(&mut state) == 0 {
                return state == QUNS_ACCEPTS_NOTIFICATIONS;
            }
        }
        true
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
    }

    pub fn spawn_play(kind: AnimKind, force: bool) {
        if !force && !accepts_overlay() {
            return;
        }
        if RUNNING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return;
        }
        std::thread::spawn(move || {
            let _guard = RunGuard;
            run_overlay(kind);
        });
    }

    fn run_overlay(kind: AnimKind) {
        let class_name: Vec<u16> = "DominiVpnTaskbarAnim\0".encode_utf16().collect();
        unsafe {
            let hinst = GetModuleHandleW(std::ptr::null());
            CLASS_ONCE.call_once(|| {
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinst,
                    hIcon: std::ptr::null_mut(),
                    hCursor: std::ptr::null_mut(),
                    hbrBackground: std::ptr::null_mut(),
                    lpszMenuName: std::ptr::null(),
                    lpszClassName: class_name.as_ptr(),
                };
                RegisterClassW(&wc);
            });

            let mut work: RECT = std::mem::zeroed();
            if SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut work as *mut RECT).cast(), 0) == 0 {
                return;
            }
            let x = work.right - W as i32 - 8;
            let y = work.bottom - H as i32 + 2;

            let ex = WS_EX_LAYERED
                | WS_EX_TOPMOST
                | WS_EX_TOOLWINDOW
                | WS_EX_NOACTIVATE
                | WS_EX_TRANSPARENT;
            let hwnd = CreateWindowExW(
                ex,
                class_name.as_ptr(),
                std::ptr::null(),
                WS_POPUP,
                x,
                y,
                W as i32,
                H as i32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinst,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return;
            }

            let screen_dc = GetDC(std::ptr::null_mut());
            let mem_dc = CreateCompatibleDC(screen_dc);
            let bmi = BITMAPINFO {
                bmiHeader: BITMAPINFOHEADER {
                    biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: W as i32,
                    biHeight: -(H as i32), // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                },
                bmiColors: [std::mem::zeroed()],
            };
            let mut bits: *mut std::ffi::c_void = std::ptr::null_mut();
            let bmp = CreateDIBSection(
                mem_dc,
                &bmi,
                DIB_RGB_COLORS,
                &mut bits,
                std::ptr::null_mut(),
                0,
            );
            if bmp.is_null() || bits.is_null() {
                DeleteDC(mem_dc);
                ReleaseDC(std::ptr::null_mut(), screen_dc);
                DestroyWindow(hwnd);
                return;
            }
            let old_bmp = SelectObject(mem_dc, bmp);
            ShowWindow(hwnd, SW_SHOWNOACTIVATE);

            let total_frames = 165usize; // ~5.5 с при 30 FPS
            let pt_dst = POINT { x, y };
            let pt_src = POINT { x: 0, y: 0 };
            let sz = SIZE {
                cx: W as i32,
                cy: H as i32,
            };
            for f in 0..total_frames {
                let t = f as f32 / (total_frames - 1) as f32;
                let frame = render_frame(kind, t);
                std::ptr::copy_nonoverlapping(frame.as_ptr(), bits as *mut u8, frame.len());

                let fade = if f < 12 {
                    f as f32 / 12.0
                } else if f + 18 >= total_frames {
                    (total_frames - 1 - f) as f32 / 18.0
                } else {
                    1.0
                };
                let blend = BLENDFUNCTION {
                    BlendOp: AC_SRC_OVER as u8,
                    BlendFlags: 0,
                    SourceConstantAlpha: (fade.clamp(0.0, 1.0) * 255.0).round() as u8,
                    AlphaFormat: AC_SRC_ALPHA as u8,
                };
                UpdateLayeredWindow(
                    hwnd, screen_dc, &pt_dst, &sz, mem_dc, &pt_src, 0, &blend, ULW_ALPHA,
                );

                let mut msg: MSG = std::mem::zeroed();
                while PeekMessageW(&mut msg, hwnd, 0, 0, PM_REMOVE) != 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                std::thread::sleep(Duration::from_millis(33));
            }

            SelectObject(mem_dc, old_bmp);
            DeleteObject(bmp);
            DeleteDC(mem_dc);
            ReleaseDC(std::ptr::null_mut(), screen_dc);
            DestroyWindow(hwnd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decides_animation_on_significant_changes() {
        assert_eq!(
            decide_kind(Color::Red, Some(10), Color::Green, Some(95)),
            Some(AnimKind::Ride)
        );
        assert_eq!(
            decide_kind(Color::Green, Some(95), Color::Red, None),
            Some(AnimKind::Fix)
        );
        assert_eq!(
            decide_kind(Color::Green, Some(92), Color::Yellow, Some(60)),
            Some(AnimKind::Tree)
        );
        assert_eq!(
            decide_kind(Color::Green, Some(90), Color::Green, Some(85)),
            None
        );
        assert_eq!(decide_kind(Color::Gray, None, Color::Green, Some(90)), None);
    }

    #[test]
    fn renders_all_scenes_with_visible_pixels() {
        for kind in [AnimKind::Ride, AnimKind::Tree, AnimKind::Fix] {
            let buf = render_frame(kind, 0.45);
            assert_eq!(buf.len(), W * H * 4);
            let non_empty = buf.as_chunks::<4>().0.iter().filter(|p| p[3] > 20).count();
            assert!(non_empty > 200, "сцена {kind:?} должна быть видна");
        }
    }
}
