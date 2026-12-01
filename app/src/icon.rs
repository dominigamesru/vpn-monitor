//! Иконка-светофор (Вариант B): сплошная цветная плитка с чёткими антиалиасными векторными цифрами
//! (рендерится точно в системный размер трея `SM_CXSMICON` — 16/24/32 px без замыливания при масштабировании);
//! при предупреждении «Мир без Happ» (зелёный офис) — янтарная нижняя треть; во время проверки —
//! синяя точка с обводкой в правом верхнем углу.
#![allow(clippy::needless_range_loop, clippy::too_many_arguments)]

use crate::score::{Badge, Color};
use std::f32::consts::PI;

pub const SIZE: u32 = 32;

type Rgba = [u8; 4];

pub fn color_rgba(c: Color) -> Rgba {
    match c {
        Color::Green => [0x1c, 0x9e, 0x47, 0xff],
        Color::Yellow => [0xd9, 0x86, 0x00, 0xff],
        Color::Red => [0xd6, 0x2c, 0x2c, 0xff],
        Color::Gray => GRAY,
    }
}
const GRAY: Rgba = [0x66, 0x6e, 0x7a, 0xff];
const WHITE: Rgba = [0xff, 0xff, 0xff, 0xff];
const SHADOW: Rgba = [0x00, 0x00, 0x00, 0x38];
const DARK: Rgba = [0x18, 0x20, 0x2b, 0xff];
const BLUE: Rgba = [0x2f, 0x7c, 0xf6, 0xff];
const AMBER: Rgba = [0xe8, 0x9c, 0x00, 0xff];

/// Нативный размер иконки трея Windows (`SM_CXSMICON`: 16 на 100% DPI, 24 на 150%, 32 на 200%).
pub fn native_tray_size() -> u32 {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSMICON};
        let s = unsafe { GetSystemMetrics(SM_CXSMICON) };
        if (16..=64).contains(&s) {
            return s as u32;
        }
    }
    SIZE
}

/// Холст `size × size` RGBA с аналитическим антиалиасингом.
pub struct Canvas {
    size: u32,
    pub px: Vec<u8>,
}

impl Canvas {
    fn new(size: u32) -> Self {
        Self {
            size,
            px: vec![0; (size * size * 4) as usize],
        }
    }

    fn blend(&mut self, x: i32, y: i32, c: Rgba, a: f32) {
        if x < 0 || y < 0 || x >= self.size as i32 || y >= self.size as i32 || a <= 0.001 {
            return;
        }
        let i = ((y as u32 * self.size + x as u32) * 4) as usize;
        let a = a.clamp(0.0, 1.0) * c[3] as f32 / 255.0;
        let da = self.px[i + 3] as f32 / 255.0;
        let oa = a + da * (1.0 - a);
        for k in 0..3 {
            let v = (c[k] as f32 * a + self.px[i + k] as f32 * da * (1.0 - a)) / oa.max(1e-6);
            self.px[i + k] = v.round() as u8;
        }
        self.px[i + 3] = (oa * 255.0).round() as u8;
    }

    /// Скруглённый прямоугольник с мягким антиалиасным краем.
    fn round_rect(&mut self, x0: f32, y0: f32, w: f32, h: f32, r: f32, c: Rgba) {
        let r = r.min(w * 0.5).min(h * 0.5);
        let (x_min, x_max) = (x0 + r, (x0 + w - r).max(x0 + r));
        let (y_min, y_max) = (y0 + r, (y0 + h - r).max(y0 + r));
        for y in 0..self.size as i32 {
            for x in 0..self.size as i32 {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let cx = px.clamp(x_min, x_max);
                let cy = py.clamp(y_min, y_max);
                let d = ((px - cx).powi(2) + (py - cy).powi(2)).sqrt();
                self.blend(x, y, c, r - d + 0.5);
            }
        }
    }

    /// Плавная линия-капсула (SDF) с антиалиасингом.
    fn capsule(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thick: f32, c: Rgba) {
        let r = thick * 0.5;
        let min_x = (x0.min(x1) - r - 1.5).floor() as i32;
        let max_x = (x0.max(x1) + r + 1.5).ceil() as i32;
        let min_y = (y0.min(y1) - r - 1.5).floor() as i32;
        let max_y = (y0.max(y1) + r + 1.5).ceil() as i32;
        let (dx, dy) = (x1 - x0, y1 - y0);
        let len2 = dx * dx + dy * dy;
        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let t = if len2 > 1e-5 {
                    (((px - x0) * dx + (py - y0) * dy) / len2).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let d = ((px - (x0 + t * dx)).powi(2) + (py - (y0 + t * dy)).powi(2)).sqrt();
                self.blend(x, y, c, r + 0.5 - d);
            }
        }
    }

    /// Круглая точка с антиалиасингом.
    fn dot(&mut self, cx: f32, cy: f32, r: f32, c: Rgba) {
        let min_x = (cx - r - 1.5).floor() as i32;
        let max_x = (cx + r + 1.5).ceil() as i32;
        let min_y = (cy - r - 1.5).floor() as i32;
        let max_y = (cy + r + 1.5).ceil() as i32;
        for y in min_y..=max_y {
            for x in min_x..=max_x {
                let d = ((x as f32 + 0.5 - cx).powi(2) + (y as f32 + 0.5 - cy).powi(2)).sqrt();
                self.blend(x, y, c, r + 0.5 - d);
            }
        }
    }

    /// Гладкая полилиния через список точек (без наслоения прозрачности в стыках — через SDF всей фигуры!).
    fn stroke_paths(&mut self, paths: &[Vec<(f32, f32)>], thick: f32, c: Rgba) {
        let r = thick * 0.5;
        let mut min_x = f32::INFINITY;
        let mut max_x = f32::NEG_INFINITY;
        let mut min_y = f32::INFINITY;
        let mut max_y = f32::NEG_INFINITY;
        for path in paths {
            for &(x, y) in path {
                min_x = min_x.min(x);
                max_x = max_x.max(x);
                min_y = min_y.min(y);
                max_y = max_y.max(y);
            }
        }
        if !min_x.is_finite() {
            return;
        }
        let ix0 = (min_x - r - 1.5).floor() as i32;
        let ix1 = (max_x + r + 1.5).ceil() as i32;
        let iy0 = (min_y - r - 1.5).floor() as i32;
        let iy1 = (max_y + r + 1.5).ceil() as i32;
        for y in iy0..=iy1 {
            for x in ix0..=ix1 {
                let (px, py) = (x as f32 + 0.5, y as f32 + 0.5);
                let mut best = f32::INFINITY;
                for path in paths {
                    if path.len() == 1 {
                        let (ax, ay) = path[0];
                        let d = ((px - ax).powi(2) + (py - ay).powi(2)).sqrt();
                        best = best.min(d);
                    } else {
                        for seg in path.windows(2) {
                            let ((x0, y0), (x1, y1)) = (seg[0], seg[1]);
                            let (dx, dy) = (x1 - x0, y1 - y0);
                            let len2 = dx * dx + dy * dy;
                            let t = if len2 > 1e-5 {
                                (((px - x0) * dx + (py - y0) * dy) / len2).clamp(0.0, 1.0)
                            } else {
                                0.0
                            };
                            let d = ((px - (x0 + t * dx)).powi(2) + (py - (y0 + t * dy)).powi(2))
                                .sqrt();
                            best = best.min(d);
                        }
                    }
                }
                let cov = r + 0.5 - best;
                if cov > 0.0 {
                    self.blend(x, y, c, cov);
                }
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
        for y in 0..self.size as i32 {
            for x in 0..self.size as i32 {
                let (dx, dy) = (x as f32 + 0.5 - cx, y as f32 + 0.5 - cy);
                let d = (dx * dx + dy * dy).sqrt();
                let ang = dy.atan2(dx).to_degrees().rem_euclid(360.0);
                if ang >= from_deg && ang <= to_deg {
                    self.blend(x, y, c, width / 2.0 - (d - r).abs() + 0.5);
                }
            }
        }
    }

    /// Чёткий векторный глиф в прямоугольнике `(x0, y0, w, h)` с мягкой тенью для контраста на жёлтом/зелёном.
    fn glyph_vec(&mut self, ch: char, x0: f32, y0: f32, w: f32, h: f32, thick: f32, c: Rgba) {
        let norm = glyph_paths(ch);
        let map = |paths: &[Vec<(f32, f32)>], dx: f32, dy: f32| -> Vec<Vec<(f32, f32)>> {
            paths
                .iter()
                .map(|p| {
                    p.iter()
                        .map(|&(nx, ny)| (x0 + nx * w + dx, y0 + ny * h + dy))
                        .collect()
                })
                .collect()
        };
        let sh_dy = (self.size as f32 / 24.0).clamp(0.7, 1.5);
        self.stroke_paths(&map(&norm, 0.0, sh_dy), thick, SHADOW);
        self.stroke_paths(&map(&norm, 0.0, 0.0), thick, c);
    }
}

fn arc_pts(
    cx: f32,
    cy: f32,
    rx: f32,
    ry: f32,
    deg0: f32,
    deg1: f32,
    steps: usize,
) -> Vec<(f32, f32)> {
    (0..=steps)
        .map(|i| {
            let t = i as f32 / steps as f32;
            let a = (deg0 + (deg1 - deg0) * t) * PI / 180.0;
            (cx + rx * a.cos(), cy + ry * a.sin())
        })
        .collect()
}

/// Чистые геометрические векторные глифы в нормированном квадрате `[0..1] × [0..1]`.
fn glyph_paths(ch: char) -> Vec<Vec<(f32, f32)>> {
    match ch {
        '0' => {
            let mut p = arc_pts(0.50, 0.27, 0.36, 0.22, 180.0, 360.0, 12);
            p.extend(arc_pts(0.50, 0.73, 0.36, 0.22, 0.0, 180.0, 12));
            p.push(p[0]);
            vec![p]
        }
        '1' => vec![
            vec![(0.24, 0.26), (0.56, 0.06), (0.56, 0.94)],
            vec![(0.24, 0.94), (0.86, 0.94)],
        ],
        '2' => {
            let mut p = arc_pts(0.50, 0.28, 0.36, 0.22, 195.0, 385.0, 14);
            p.push((0.14, 0.94));
            p.push((0.88, 0.94));
            vec![p]
        }
        '3' => {
            let p1 = arc_pts(0.48, 0.27, 0.35, 0.21, 210.0, 450.0, 14);
            let p2 = arc_pts(0.48, 0.72, 0.37, 0.23, -90.0, 155.0, 14);
            vec![p1, p2]
        }
        '4' => vec![
            vec![(0.68, 0.06), (0.10, 0.64), (0.92, 0.64)],
            vec![(0.68, 0.06), (0.68, 0.94)],
        ],
        '5' => {
            let mut p = vec![(0.84, 0.06), (0.20, 0.06), (0.18, 0.45)];
            p.extend(arc_pts(0.49, 0.69, 0.37, 0.25, 220.0, 505.0, 16));
            vec![p]
        }
        '6' => {
            let mut p = arc_pts(0.52, 0.36, 0.36, 0.30, 305.0, 180.0, 12);
            p.push((0.16, 0.69));
            let mut loop_p = arc_pts(0.51, 0.69, 0.35, 0.25, 0.0, 360.0, 18);
            loop_p.push(loop_p[0]);
            vec![p, loop_p]
        }
        '7' => vec![vec![(0.10, 0.06), (0.90, 0.06), (0.34, 0.94)]],
        '8' => {
            let mut top = arc_pts(0.50, 0.27, 0.33, 0.21, 0.0, 360.0, 18);
            top.push(top[0]);
            let mut bot = arc_pts(0.50, 0.72, 0.37, 0.23, 0.0, 360.0, 18);
            bot.push(bot[0]);
            vec![top, bot]
        }
        '9' => {
            let mut top = arc_pts(0.49, 0.31, 0.35, 0.25, 0.0, 360.0, 18);
            top.push(top[0]);
            let mut tail = vec![(0.84, 0.31)];
            tail.extend(arc_pts(0.48, 0.64, 0.36, 0.30, 0.0, 125.0, 12));
            vec![top, tail]
        }
        '!' => vec![vec![(0.50, 0.08), (0.50, 0.64)], vec![(0.50, 0.90)]],
        '?' => {
            let mut p = arc_pts(0.50, 0.28, 0.32, 0.22, 195.0, 415.0, 14);
            p.push((0.50, 0.56));
            p.push((0.50, 0.65));
            vec![p, vec![(0.50, 0.90)]]
        }
        'x' => vec![
            vec![(0.16, 0.16), (0.84, 0.84)],
            vec![(0.84, 0.16), (0.16, 0.84)],
        ],
        '|' => vec![
            vec![(0.28, 0.10), (0.28, 0.90)],
            vec![(0.72, 0.10), (0.72, 0.90)],
        ],
        '-' => vec![vec![(0.16, 0.50), (0.84, 0.50)]],
        _ => vec![],
    }
}

/// Готовая иконка RGBA 32×32 (для `.ico` фавикона и уведомлений).
pub fn render(badge: Badge, color: Color, checking: bool) -> Vec<u8> {
    render_sized(badge, color, checking, false, SIZE)
}

/// То же, с флагом предупреждения по «Миру» (32×32 RGBA).
pub fn render_full(badge: Badge, color: Color, checking: bool, world_warn: bool) -> Vec<u8> {
    render_sized(badge, color, checking, world_warn, SIZE)
}

/// Иконка произвольного квадратного размера (`16..=64` px — точно под системный DPI трея Windows без замыливания).
pub fn render_sized(
    badge: Badge,
    color: Color,
    checking: bool,
    world_warn: bool,
    size: u32,
) -> Vec<u8> {
    let mut c = Canvas::new(size);
    let s = size as f32;
    let k = s / 32.0;
    let col = match badge {
        Badge::Unknown | Badge::Captive | Badge::Paused | Badge::NoInternet => GRAY,
        _ => color_rgba(color),
    };
    // Сплошная цветная плитка с мягким скруглением
    let pad = (1.0 * k).max(0.5);
    c.round_rect(pad, pad, s - pad * 2.0, s - pad * 2.0, 6.8 * k, col);
    let show_world_band = world_warn && matches!(badge, Badge::Score(_)) && color == Color::Green;
    if show_world_band {
        c.round_rect(pad, 22.0 * k, s - pad * 2.0, 9.0 * k, 4.0 * k, AMBER);
    }

    let thick = (2.85 * k).max(1.6);
    match badge {
        Badge::Score(n) => {
            let text = format!("{:02}", n.clamp(1, 99));
            let (gw, gh, gap, y0) = if show_world_band {
                (10.0 * k, 13.5 * k, 2.8 * k, 4.2 * k)
            } else {
                (10.4 * k, 17.5 * k, 2.8 * k, 7.2 * k)
            };
            let total_w = gw * 2.0 + gap;
            let x0 = (s - total_w) * 0.5;
            for (idx, ch) in text.chars().enumerate() {
                c.glyph_vec(ch, x0 + idx as f32 * (gw + gap), y0, gw, gh, thick, WHITE);
            }
        }
        Badge::WeakInternet(bars) => {
            let (cx, cy) = (16.0 * k, 23.0 * k);
            c.dot(cx, cy, 2.3 * k, WHITE);
            if bars >= 2 {
                c.ring_arc(cx, cy, 6.4 * k, 2.6 * k, 220.0, 320.0, WHITE);
            }
            if bars >= 3 {
                c.ring_arc(cx, cy, 11.4 * k, 2.6 * k, 222.0, 318.0, WHITE);
            }
        }
        Badge::Unknown => {
            c.glyph_vec(
                '-',
                9.0 * k,
                7.0 * k,
                14.0 * k,
                18.0 * k,
                thick * 1.1,
                WHITE,
            );
        }
        _ => {
            let ch = match badge {
                Badge::NoVpn => '!',
                Badge::Captive => '?',
                Badge::Paused => '|',
                _ => 'x',
            };
            c.glyph_vec(ch, 9.5 * k, 6.5 * k, 13.0 * k, 19.0 * k, thick * 1.1, WHITE);
        }
    }
    if checking {
        // синяя точка «идёт проверка» с тёмной обводкой в правом верхнем углу
        c.dot(26.5 * k, 5.5 * k, 4.5 * k, DARK);
        c.dot(26.5 * k, 5.5 * k, 3.0 * k, BLUE);
    }
    let _ = Canvas::capsule; // оставляем примитив для будущих значков
    c.px
}

#[cfg(has_favicon)]
const EMBEDDED_FAVICON: &[u8] = include_bytes!("../assets/favicon.ico");

/// Масштабирует исходное RGBA-изображение с сохранением пропорций (билинейно) на квадратный холст `size × size`.
fn scale_rgba_fit(src: &[u8], sw: u32, sh: u32, size: u32) -> Vec<u8> {
    let mut dst = vec![0u8; (size * size * 4) as usize];
    if sw == 0 || sh == 0 || size == 0 || src.len() < (sw * sh * 4) as usize {
        return dst;
    }
    let max_d = sw.max(sh) as f32;
    let out_w = (sw as f32 / max_d * size as f32).max(1.0);
    let out_h = (sh as f32 / max_d * size as f32).max(1.0);
    let ox = (size as f32 - out_w) * 0.5;
    let oy = (size as f32 - out_h) * 0.5;

    let sample = |x: u32, y: u32| -> [f32; 4] {
        let i = ((y * sw + x) * 4) as usize;
        let a = src[i + 3] as f32 / 255.0;
        // премультиплицированный альфа-канал убирает тёмную кайму на границах прозрачности
        [
            src[i] as f32 * a,
            src[i + 1] as f32 * a,
            src[i + 2] as f32 * a,
            a,
        ]
    };

    for y in 0..size {
        let fy = (y as f32 + 0.5 - oy) / out_h * sh as f32 - 0.5;
        if fy < -0.5 || fy > sh as f32 - 0.5 {
            continue;
        }
        let y0 = fy.floor().clamp(0.0, (sh - 1) as f32) as u32;
        let y1 = (y0 + 1).min(sh - 1);
        let ty = (fy - y0 as f32).clamp(0.0, 1.0);
        for x in 0..size {
            let fx = (x as f32 + 0.5 - ox) / out_w * sw as f32 - 0.5;
            if fx < -0.5 || fx > sw as f32 - 0.5 {
                continue;
            }
            let x0 = fx.floor().clamp(0.0, (sw - 1) as f32) as u32;
            let x1 = (x0 + 1).min(sw - 1);
            let tx = (fx - x0 as f32).clamp(0.0, 1.0);

            let c00 = sample(x0, y0);
            let c10 = sample(x1, y0);
            let c01 = sample(x0, y1);
            let c11 = sample(x1, y1);
            let mut acc = [0.0f32; 4];
            for k in 0..4 {
                let top = c00[k] * (1.0 - tx) + c10[k] * tx;
                let bot = c01[k] * (1.0 - tx) + c11[k] * tx;
                acc[k] = top * (1.0 - ty) + bot * ty;
            }
            let oi = ((y * size + x) * 4) as usize;
            let a = acc[3].clamp(0.0, 1.0);
            if a > 0.002 {
                dst[oi] = (acc[0] / a).clamp(0.0, 255.0).round() as u8;
                dst[oi + 1] = (acc[1] / a).clamp(0.0, 255.0).round() as u8;
                dst[oi + 2] = (acc[2] / a).clamp(0.0, 255.0).round() as u8;
                dst[oi + 3] = (a * 255.0).clamp(0.0, 255.0).round() as u8;
            }
        }
    }
    dst
}

/// Запасной логотип Domini (если сборка локальная без `assets/favicon.ico`): оранжевая плитка с белой «D».
fn render_logo_fallback(size: u32) -> Vec<u8> {
    let s = size.max(16);
    let k = s as f32 / 32.0;
    let mut c = Canvas::new(s);
    let pad = (1.0 * k).round();
    c.round_rect(
        pad,
        pad,
        s as f32 - 2.0 * pad,
        s as f32 - 2.0 * pad,
        6.5 * k,
        [0xec, 0x7b, 0x16, 0xff],
    );
    let th = (3.0 * k).max(1.8);
    // Стилизованная «D»
    c.capsule(10.0 * k, 8.0 * k, 10.0 * k, 24.0 * k, th, WHITE);
    c.capsule(10.0 * k, 8.0 * k, 16.0 * k, 8.0 * k, th, WHITE);
    c.capsule(10.0 * k, 24.0 * k, 16.0 * k, 24.0 * k, th, WHITE);
    let steps = 12;
    let (cx, cy, rx, ry) = (16.0 * k, 16.0 * k, 6.5 * k, 8.0 * k);
    for i in 0..steps {
        let a0 = -PI * 0.5 + PI * (i as f32 / steps as f32);
        let a1 = -PI * 0.5 + PI * ((i + 1) as f32 / steps as f32);
        c.capsule(
            cx + rx * a0.cos(),
            cy + ry * a0.sin(),
            cx + rx * a1.cos(),
            cy + ry * a1.sin(),
            th,
            WHITE,
        );
    }
    c.px
}

/// Официальный логотип `dominigames.com/favicon.ico` в нативном размере трея (режим мастера настройки).
pub fn render_logo_sized(size: u32) -> Vec<u8> {
    #[cfg(has_favicon)]
    {
        if let Ok(dir) = ico::IconDir::read(std::io::Cursor::new(EMBEDDED_FAVICON))
            && let Some(entry) = dir.entries().iter().max_by_key(|e| e.width() * e.height())
            && let Ok(img) = entry.decode()
        {
            return scale_rgba_fit(img.rgba_data(), img.width(), img.height(), size.max(16));
        }
    }
    let _ = scale_rgba_fit;
    render_logo_fallback(size)
}

/// Официальный `.ico` логотипа Domini для шапки мастера (`/domini-logo.ico`).
pub fn logo_ico() -> Vec<u8> {
    #[cfg(has_favicon)]
    {
        EMBEDDED_FAVICON.to_vec()
    }
    #[cfg(not(has_favicon))]
    {
        to_ico(&render_logo_fallback(SIZE))
    }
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
        for sz in [16u32, 24, 32] {
            for (b, c) in [
                (Badge::Score(7), Color::Green),
                (Badge::Score(74), Color::Yellow),
                (Badge::Score(99), Color::Green),
                (Badge::NoVpn, Color::Red),
                (Badge::WeakInternet(2), Color::Yellow),
                (Badge::Unknown, Color::Red),
                (Badge::NoInternet, Color::Gray),
                (Badge::Captive, Color::Gray),
                (Badge::Paused, Color::Gray),
            ] {
                let px = render_sized(b, c, false, false, sz);
                assert_eq!(px.len(), (sz * sz * 4) as usize);
                assert!(px.chunks(4).any(|p| p[3] > 0));
            }
        }
        // Вариант с янтарной полосой «Мир без Happ»
        let w = render_full(Badge::Score(92), Color::Green, true, true);
        assert_eq!(w.len(), (SIZE * SIZE * 4) as usize);
        assert!(w.chunks(4).any(|p| p == AMBER));
        assert_eq!(
            render(Badge::Unknown, Color::Red, true).len(),
            (SIZE * SIZE * 4) as usize
        );
        // Логотип Domini для мастера настройки (и билинейный рескейл)
        for sz in [16u32, 24, 32] {
            let lg = render_logo_sized(sz);
            assert_eq!(lg.len(), (sz * sz * 4) as usize);
            assert!(lg.chunks(4).any(|p| p[3] > 0));
        }
        assert!(!logo_ico().is_empty());
        let src = vec![255u8; 4 * 4 * 4];
        let scaled = scale_rgba_fit(&src, 4, 4, 8);
        assert_eq!(scaled.len(), 8 * 8 * 4);
        assert!(scaled.chunks(4).any(|p| p[3] == 255));
    }
}
