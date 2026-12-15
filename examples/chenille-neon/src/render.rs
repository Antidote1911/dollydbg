//! Rendu néon : passe additive pour les halos, puis formes nettes par-dessus.

use crate::game::*;
use crate::maze::Maze;
use crate::pad::{self, B};
use macroquad::color::hsl_to_rgb;
use macroquad::miniquad::{BlendFactor, BlendState, BlendValue, Equation, PipelineParams};
use macroquad::prelude::*;
use std::f32::consts::{PI, TAU};

/// agrandissement des personnages : ils remplissent mieux les couloirs
const ENT_SCALE: f32 = 1.15;

const BG: Color = Color::new(0.024, 0.016, 0.06, 1.0);

const VS: &str = r#"#version 100
attribute vec3 position;
attribute vec2 texcoord;
attribute vec4 color0;
varying lowp vec2 uv;
varying lowp vec4 color;
uniform mat4 Model;
uniform mat4 Projection;
void main() {
    gl_Position = Projection * Model * vec4(position, 1.0);
    color = color0 / 255.0;
    uv = texcoord;
}"#;

const FS: &str = r#"#version 100
varying lowp vec2 uv;
varying lowp vec4 color;
uniform sampler2D Texture;
void main() {
    gl_FragColor = color * texture2D(Texture, uv);
}"#;

fn rgba(c: Color, a: f32) -> Color {
    Color::new(c.r, c.g, c.b, c.a * a)
}

fn mix(a: Color, b: Color, t: f32) -> Color {
    Color::new(a.r + (b.r - a.r) * t, a.g + (b.g - a.g) * t, a.b + (b.b - a.b) * t, a.a + (b.a - a.a) * t)
}

#[derive(Clone, Copy, PartialEq)]
pub enum Align {
    Left,
    Center,
    Right,
}

pub struct Gfx {
    font: Font,
    glow: Texture2D,
    add: Option<Material>,
    segs_for: usize,
    segs: Vec<(Vec2, Vec2)>,
    s: f32,
    ox: f32,
    oy: f32,
    hud_top: f32,
    hud_h: f32,
    mw: f32,
    mh: f32,
}

/// retrait du contour des murs par rapport au bord des cases (en cases)
const WALL_INSET: f32 = 0.18;

/// Contour fin de chaque îlot de murs (en unités de case), segments alignés fusionnés.
fn wall_segments(m: &Maze) -> Vec<(Vec2, Vec2)> {
    let ins = WALL_INSET;
    let wall = |x: i32, y: i32| m.tile(x, y);
    let mut raw = Vec::new();
    for y in 0..m.th {
        for x in 0..m.tw {
            if !wall(x, y) {
                continue;
            }
            for (nx, ny) in DIRS {
                if wall(x + nx, y + ny) {
                    continue;
                }
                let (tx, ty) = (-ny, nx);
                let c = vec2(x as f32 + 0.5 + nx as f32 * (0.5 - ins), y as f32 + 0.5 + ny as f32 * (0.5 - ins));
                let ext = |s: i32| {
                    let (ax, ay) = (x + tx * s, y + ty * s);
                    if !wall(ax, ay) {
                        0.5 - ins
                    } else if wall(ax + nx, ay + ny) {
                        0.5 + ins
                    } else {
                        0.5
                    }
                };
                let t = vec2(tx as f32, ty as f32);
                let (a, b) = (c + t * ext(1), c - t * ext(-1));
                if (a.x, a.y) <= (b.x, b.y) {
                    raw.push((a, b));
                } else {
                    raw.push((b, a));
                }
            }
        }
    }
    // fusion des segments alignés et contigus
    let mut out: Vec<(Vec2, Vec2)> = Vec::new();
    for horizontal in [true, false] {
        let mut v: Vec<(Vec2, Vec2)> = raw
            .iter()
            .copied()
            .filter(|(a, b)| if horizontal { (a.y - b.y).abs() < 1e-4 } else { (a.x - b.x).abs() < 1e-4 && (a.y - b.y).abs() > 1e-4 })
            .collect();
        v.sort_by(|p, q| {
            let kp = if horizontal { (p.0.y, p.0.x) } else { (p.0.x, p.0.y) };
            let kq = if horizontal { (q.0.y, q.0.x) } else { (q.0.x, q.0.y) };
            kp.partial_cmp(&kq).unwrap()
        });
        let start = out.len();
        for s in v {
            if out.len() > start {
                let last = out.last_mut().unwrap();
                let same_line = if horizontal { (last.0.y - s.0.y).abs() < 1e-4 } else { (last.0.x - s.0.x).abs() < 1e-4 };
                let touching = if horizontal { s.0.x <= last.1.x + 1e-3 } else { s.0.y <= last.1.y + 1e-3 };
                if same_line && touching {
                    if horizontal {
                        last.1.x = last.1.x.max(s.1.x);
                    } else {
                        last.1.y = last.1.y.max(s.1.y);
                    }
                    continue;
                }
            }
            out.push(s);
        }
    }
    out
}

impl Gfx {
    pub fn new(font: Font) -> Gfx {
        let n = 64u16;
        let mut img = Image::gen_image_color(n, n, Color::new(1.0, 1.0, 1.0, 0.0));
        for y in 0..n {
            for x in 0..n {
                let dx = (x as f32 + 0.5) / n as f32 * 2.0 - 1.0;
                let dy = (y as f32 + 0.5) / n as f32 * 2.0 - 1.0;
                let d = (dx * dx + dy * dy).sqrt();
                let a = (1.0 - d).max(0.0).powf(2.2);
                img.set_pixel(x as u32, y as u32, Color::new(1.0, 1.0, 1.0, a));
            }
        }
        let glow = Texture2D::from_image(&img);
        glow.set_filter(FilterMode::Linear);
        let add = load_material(
            ShaderSource::Glsl { vertex: VS, fragment: FS },
            MaterialParams {
                pipeline_params: PipelineParams {
                    color_blend: Some(BlendState::new(
                        Equation::Add,
                        BlendFactor::Value(BlendValue::SourceAlpha),
                        BlendFactor::One,
                    )),
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .ok();
        Gfx {
            font,
            glow,
            add,
            segs_for: usize::MAX,
            segs: vec![],
            s: 20.0,
            ox: 0.0,
            oy: 0.0,
            hud_top: 0.0,
            hud_h: 40.0,
            mw: 0.0,
            mh: 0.0,
        }
    }

    fn layout(&mut self, g: &Game) {
        let (w, h) = (g.maze.w as f32, g.maze.h as f32);
        let (sw, sh) = (screen_width(), screen_height());
        self.s = ((sw - 32.0) / w).min((sh - 16.0) / (h + 2.4)).floor().max(6.0);
        self.hud_h = (self.s * 2.2).round();
        self.mw = w * self.s;
        self.mh = h * self.s;
        self.hud_top = ((sh - self.hud_h - self.mh) / 2.0).floor();
        self.ox = ((sw - self.mw) / 2.0).floor();
        self.oy = self.hud_top + self.hud_h;
        let id = g.maze.id as usize;
        if id != self.segs_for {
            self.segs = wall_segments(&g.maze);
            self.segs_for = id;
        }
    }

    fn scr(&self, p: Vec2) -> Vec2 {
        vec2(self.ox + (p.x + 0.5) * self.s, self.oy + (p.y + 0.5) * self.s)
    }

    /// Positions écran d'un objet, avec sa copie de l'autre côté d'un tunnel.
    fn copies(&self, g: &Game, p: Vec2) -> Vec<Vec2> {
        let w = g.maze.w as f32;
        let c = self.scr(p);
        let mut v = vec![c];
        if p.x < 0.5 {
            v.push(c + vec2(w * self.s, 0.0));
        }
        if p.x > w - 1.5 {
            v.push(c - vec2(w * self.s, 0.0));
        }
        v
    }

    fn additive(&self, on: bool) {
        if let Some(m) = &self.add {
            if on {
                gl_use_material(m);
            } else {
                gl_use_default_material();
            }
        }
    }

    fn glow_at(&self, c: Vec2, r: f32, col: Color) {
        draw_texture_ex(
            &self.glow,
            c.x - r,
            c.y - r,
            col,
            DrawTextureParams { dest_size: Some(vec2(r * 2.0, r * 2.0)), ..Default::default() },
        );
    }

    fn orb(&self, c: Vec2, r: f32, col: Color, dark: Color) {
        draw_circle(c.x, c.y, r, dark);
        draw_circle(c.x - r * 0.1, c.y - r * 0.1, r * 0.82, col);
        draw_circle(c.x - r * 0.32, c.y - r * 0.32, r * 0.3, Color::new(1.0, 1.0, 1.0, 0.7));
    }

    pub fn text(&self, s: &str, x: f32, y: f32, size: f32, col: Color, align: Align, glow: bool) {
        let fs = size.clamp(6.0, 200.0) as u16;
        let d = measure_text(s, Some(&self.font), fs, 1.0);
        let x0 = match align {
            Align::Left => x,
            Align::Center => x - d.width / 2.0,
            Align::Right => x - d.width,
        };
        let by = y - d.height / 2.0 + d.offset_y;
        if glow {
            self.additive(true);
            draw_texture_ex(
                &self.glow,
                x0 - d.width * 0.12,
                y - size * 0.9,
                rgba(col, 0.22),
                DrawTextureParams { dest_size: Some(vec2(d.width * 1.24, size * 1.8)), ..Default::default() },
            );
            let o = size * 0.05;
            for (dx, dy) in [(-o, 0.0), (o, 0.0), (0.0, -o), (0.0, o)] {
                draw_text_ex(
                    s,
                    x0 + dx,
                    by + dy,
                    TextParams { font: Some(&self.font), font_size: fs, color: rgba(col, 0.3), ..Default::default() },
                );
            }
            self.additive(false);
        }
        draw_text_ex(s, x0, by, TextParams { font: Some(&self.font), font_size: fs, color: col, ..Default::default() });
    }

    /* ------------------------------------------------------------ */

    pub fn draw(&mut self, g: &Game, muted: bool) {
        clear_background(BG);
        self.layout(g);
        let (base_ox, base_oy) = (self.ox, self.oy);
        if g.shake > 0.0 {
            let k = self.s * 0.3 * g.shake;
            self.ox += macroquad::rand::gen_range(-k, k);
            self.oy += macroquad::rand::gen_range(-k, k);
        }
        let s = self.s;
        let hue = g.maze.hue / 360.0;
        let wall_col = hsl_to_rgb(hue, 1.0, 0.6);

        // fond du labyrinthe, intérieur des îlots très légèrement teinté, points au sol
        draw_rectangle(self.ox, self.oy, self.mw, self.mh, hsl_to_rgb(hue, 0.5, 0.035));
        let dot = rgba(hsl_to_rgb(hue, 0.8, 0.7), 0.10);
        let fill = hsl_to_rgb(hue, 0.6, 0.07);
        let ins = s * WALL_INSET;
        let m = &g.maze;
        for y in 0..g.maze.h {
            for x in 0..g.maze.w {
                if m.tile(x, y) {
                    let x0 = x as f32 * s + if m.tile(x - 1, y) { 0.0 } else { ins };
                    let x1 = (x + 1) as f32 * s - if m.tile(x + 1, y) { 0.0 } else { ins };
                    let y0 = y as f32 * s + if m.tile(x, y - 1) { 0.0 } else { ins };
                    let y1 = (y + 1) as f32 * s - if m.tile(x, y + 1) { 0.0 } else { ins };
                    draw_rectangle(self.ox + x0, self.oy + y0, x1 - x0, y1 - y0, fill);
                } else {
                    let c = self.scr(vec2(x as f32, y as f32));
                    draw_circle(c.x, c.y, s * 0.045, dot);
                }
            }
        }

        /* ---------- passe additive : halos ---------- */
        self.additive(true);
        if g.power > 0.0 && g.state == State::Play {
            let a = 0.25 + 0.15 * (g.time * 10.0).sin();
            draw_rectangle_lines(self.ox - s * 0.15, self.oy - s * 0.15, self.mw + s * 0.3, self.mh + s * 0.3, s * 0.25, rgba(NEON_GOLD, a));
        }
        for (a, b) in &self.segs {
            let (a, b) = (vec2(self.ox, self.oy) + *a * s, vec2(self.ox, self.oy) + *b * s);
            draw_line(a.x, a.y, b.x, b.y, s * 0.36, rgba(wall_col, 0.07));
            draw_line(a.x, a.y, b.x, b.y, s * 0.18, rgba(wall_col, 0.16));
            draw_circle(a.x, a.y, s * 0.1, rgba(wall_col, 0.18));
            draw_circle(b.x, b.y, s * 0.1, rgba(wall_col, 0.18));
        }
        {
            self.draw_entities(g, true);
        }
        for p in &g.particles {
            let c = self.scr(p.p);
            let a = (p.life * 1.6).min(1.0);
            self.glow_at(c, p.size * s * 3.0, rgba(p.color, a * 0.5));
            draw_circle(c.x, c.y, p.size * s, rgba(p.color, a));
        }
        self.additive(false);

        /* ---------- murs nets ---------- */
        for (a, b) in &self.segs {
            let (a, b) = (vec2(self.ox, self.oy) + *a * s, vec2(self.ox, self.oy) + *b * s);
            let t = (s * 0.08).max(2.0);
            draw_line(a.x, a.y, b.x, b.y, t, wall_col);
            draw_circle(a.x, a.y, t / 2.0, wall_col);
            draw_circle(b.x, b.y, t / 2.0, wall_col);
            draw_line(a.x, a.y, b.x, b.y, (s * 0.025).max(1.0), Color::new(1.0, 1.0, 1.0, 0.7));
        }

        /* ---------- entités ---------- */
        self.draw_entities(g, false);
        for t in &g.texts {
            let c = self.scr(t.p);
            self.text(&t.s, c.x, c.y, (s * 0.5).max(10.0), rgba(t.color, (t.life * 1.5).min(1.0)), Align::Center, false);
        }

        // masques hors labyrinthe (débordement des tunnels)
        let pad = s * 2.0;
        draw_rectangle(self.ox - pad, self.oy - 1.0, pad, self.mh + 2.0, BG);
        draw_rectangle(self.ox + self.mw, self.oy - 1.0, pad, self.mh + 2.0, BG);

        self.ox = base_ox;
        self.oy = base_oy;
        if g.state != State::Title {
            self.draw_hud(g);
        }
        self.draw_overlay(g, muted);
    }

    fn draw_entities(&self, g: &Game, glow: bool) {
        // arbres
        for t in &g.trees {
            self.draw_tree(g, t, glow);
        }
        // boules libres
        for l in &g.loose {
            let age = g.time - l.born;
            let pop = (age * 5.0).min(1.0);
            let pulse = 0.5 + 0.5 * (g.time * 6.0 + l.ph).sin();
            let r = self.s * ENT_SCALE * 0.26 * (0.85 + 0.15 * pulse) * (0.6 + 0.4 * pop);
            for c in self.copies(g, l.p) {
                if glow {
                    self.glow_at(c, r * 3.2, Color::new(1.0, 0.7, 0.3, 0.45));
                } else {
                    draw_circle_lines(c.x, c.y, r * 1.6, self.s * 0.04, Color::new(1.0, 0.82, 0.48, 0.3 + 0.3 * pulse));
                    self.orb(c, r, Color::new(1.0, 0.82, 0.48, 1.0), Color::new(1.0, 0.48, 0.24, 1.0));
                }
            }
        }
        // spores au nid
        if g.state != State::Title {
            for d in g.drones.iter().filter(|d| d.st == DState::Home) {
                let off = (d.kind as f32 - (g.drones.len() as f32 - 1.0) / 2.0) * 0.38;
                let c = self.scr(vec2(g.maze.d.0 as f32 + off, g.maze.d.1 as f32));
                let r = self.s * ENT_SCALE * 0.2 * (1.0 + 0.12 * (g.time * 5.0 + d.kind as f32).sin());
                let col = DRONE_COLORS[d.kind];
                if glow {
                    self.glow_at(c, r * 3.0, rgba(col, 0.3));
                } else {
                    draw_circle(c.x, c.y, r, rgba(col, 0.5));
                    draw_circle_lines(c.x, c.y, r * 1.5, 1.5, rgba(col, 0.4));
                }
            }
        }
        // chenille : de la queue vers la tête
        for i in (1..=g.cat.n()).rev() {
            self.draw_segment(g, i, glow);
        }
        self.draw_head(g, glow);
        for d in g.drones.iter().filter(|d| d.st == DState::Out) {
            self.draw_drone(g, d, glow);
        }
        self.draw_player(g, glow);
    }

    fn draw_tree(&self, g: &Game, t: &Tree, glow: bool) {
        let grow = (t.age / Tree::GROW).min(1.0);
        let k = if grow < 1.0 { grow * 0.8 } else { 1.0 + 0.05 * (g.time * 3.0 + t.x as f32).sin() };
        let r = self.s * ENT_SCALE * 0.4 * k;
        let green = Color::new(0.35, 1.0, 0.6, if grow < 1.0 { 0.6 } else { 1.0 });
        for c in self.copies(g, t.p()) {
            if glow {
                self.glow_at(c, r * 2.6, rgba(green, 0.4));
                continue;
            }
            draw_rectangle(c.x - r * 0.15, c.y + r * 0.2, r * 0.3, r * 0.6, Color::new(0.85, 1.0, 0.92, green.a));
            draw_triangle(vec2(c.x - r * 0.9, c.y + r * 0.35), vec2(c.x + r * 0.9, c.y + r * 0.35), vec2(c.x, c.y - r * 0.5), mix(green, BLACK, 0.25));
            draw_triangle(vec2(c.x - r * 0.7, c.y - r * 0.15), vec2(c.x + r * 0.7, c.y - r * 0.15), vec2(c.x, c.y - r * 1.0), green);
            draw_circle(c.x - r * 0.25, c.y - r * 0.35, r * 0.08, Color::new(1.0, 1.0, 1.0, 0.8));
        }
    }

    fn draw_player(&self, g: &Game, glow: bool) {
        if g.state == State::Title {
            return;
        }
        let mut scale = 1.0;
        if g.state == State::Dying {
            scale = (1.0 - g.state_t / 0.9).max(0.0);
            if scale <= 0.0 {
                return;
            }
        }
        let pw = g.power > 0.0;
        let blink = pw && g.power < 1.2 && ((g.time * 10.0) as i32) % 2 == 0;
        let body = if pw && !blink { NEON_GOLD } else { MINT };
        let dark = if pw && !blink { Color::new(0.76, 0.48, 0.0, 1.0) } else { Color::new(0.04, 0.62, 0.47, 1.0) };
        let r = self.s * ENT_SCALE * 0.42 * scale;
        let moving = g.player.moving();
        let fy = g.player.fy as f32;
        for c in self.copies(g, g.pos(&g.player)) {
            if glow {
                self.glow_at(c, r * 3.2, rgba(body, 0.6));
                continue;
            }
            if pw {
                let rr = r * 1.45 + (g.time * 9.0).sin() * self.s * 0.05;
                draw_circle_lines(c.x, c.y, rr, self.s * 0.07, rgba(NEON_GOLD, 0.35 + 0.25 * (g.time * 12.0).sin()));
            }
            let munching = g.munch > 0.0;
            let sq = if munching {
                1.0 + (g.time * 28.0).sin().abs() * 0.1
            } else if moving {
                1.0 + (g.time * 20.0).sin() * 0.05
            } else {
                1.0
            };
            if munching {
                // anneau de progression du grignotage
                let left = (g.munch / g.munch_max).clamp(0.0, 1.0);
                let rr = r * 1.35;
                let n = 32;
                let steps = (n as f32 * left).ceil() as i32;
                for k in 0..steps {
                    let a0 = -PI / 2.0 + k as f32 / n as f32 * TAU;
                    let a1 = -PI / 2.0 + ((k + 1) as f32 / n as f32 * TAU).min(left * TAU);
                    draw_line(c.x + a0.cos() * rr, c.y + a0.sin() * rr, c.x + a1.cos() * rr, c.y + a1.sin() * rr, self.s * 0.08, rgba(g.munch_col, 0.9));
                }
            }
            if g.player.fy != 0 {
                self.cat_top(g, c, r, sq, body, dark, pw, munching, moving);
                continue;
            }
            // ---- tête de chat de profil, tournée vers sa direction ----
            // repère local : +x = vers l'avant (museau), +y = vers le bas
            let mx = g.face_x as f32; // miroir gauche/droite
            let tilt = -fy * mx * 0.45; // museau levé/baissé quand il monte/descend
            let (ts, tc) = tilt.sin_cos();
            let l = |a: f32, b: f32| {
                let (a, b) = (a * sq, b / sq);
                let (x, y) = (a * tc - b * ts, a * ts + b * tc);
                vec2(c.x + x * r * mx, c.y + y * r)
            };
            let tri = |p: [(f32, f32); 3], col: Color| draw_triangle(l(p[0].0, p[0].1), l(p[1].0, p[1].1), l(p[2].0, p[2].1), col);
            let ell = |a: f32, b: f32, rx: f32, ry: f32, col: Color| {
                let p = l(a, b);
                draw_ellipse(p.x, p.y, rx * r * sq, ry * r / sq, (tilt * mx).to_degrees(), col);
            };
            let ink = Color::new(0.08, 0.05, 0.14, 1.0);
            let pink = Color::new(1.0, 0.55, 0.68, 1.0);
            let open = if munching {
                (g.time * 30.0).sin() * 0.5 + 0.5
            } else if moving {
                (g.time * 14.0).sin().max(0.0) * 0.5
            } else {
                0.0
            };
            // oreilles pointues (celle du fond, plus sombre, puis celle de devant)
            tri([(-0.7, -0.32), (-0.15, -0.62), (-0.62, -1.38)], dark);
            tri([(-0.32, -0.58), (0.3, -0.52), (0.02, -1.42)], dark);
            tri([(-0.25, -0.6), (0.24, -0.55), (0.02, -1.28)], body);
            tri([(-0.12, -0.62), (0.14, -0.58), (0.02, -1.08)], pink);
            // crâne + museau
            ell(-0.06, 0.02, 0.84, 0.8, dark);
            ell(-0.1, -0.02, 0.76, 0.72, body);
            ell(0.55, 0.22, 0.4, 0.3, body);
            // mâchoire : s'ouvre quand il croque
            if open > 0.02 {
                tri([(0.25, 0.3), (0.92, 0.28 + 0.05 * open), (0.62, 0.32 + 0.3 * open)], ink);
                ell(0.5, 0.42 + 0.18 * open, 0.3, 0.12, body);
            }
            // reflet
            ell(-0.35, -0.38, 0.16, 0.1, Color::new(1.0, 1.0, 1.0, 0.55));
            // nez
            tri([(0.84, 0.06), (0.97, 0.1), (0.88, 0.18)], pink);
            // œil en amande, pupille fendue de chat
            let eye_col = if pw { Color::new(1.0, 0.45, 0.2, 1.0) } else { Color::new(0.85, 1.0, 0.35, 1.0) };
            ell(0.3, -0.18, 0.2, 0.15, eye_col);
            ell(0.34, -0.18, 0.045, 0.13, ink);
            let hl = l(0.27, -0.24);
            draw_circle(hl.x, hl.y, r * 0.04, WHITE);
            // moustaches
            // moustaches : partent du museau et filent vers l'arrière, le long de la joue
            for (dy0, dx1, dy1) in [(0.14, -0.32, 0.02), (0.2, -0.34, 0.4), (0.26, -0.08, 0.82)] {
                let (p0, p1) = (l(0.6, dy0), l(dx1, dy1));
                // contour sombre puis trait blanc : lisibles sur le pelage clair
                draw_line(p0.x, p0.y, p1.x, p1.y, (self.s * 0.075).max(2.5), Color::new(0.05, 0.2, 0.18, 0.8));
                draw_line(p0.x, p0.y, p1.x, p1.y, (self.s * 0.04).max(1.5), WHITE);
            }
            if munching {
                // joue pleine + bout de nourriture dans la gueule
                ell(0.35, 0.2, 0.17, 0.13, Color::new(1.0, 0.55, 0.6, 0.5));
                let m = l(0.75, 0.32 + 0.12 * open);
                draw_circle(m.x, m.y, r * 0.1 * (0.6 + 0.4 * open), g.munch_col);
            }
        }
    }

    /// Chat qui monte (vu de dos) ou qui descend (vu de face).
    #[allow(clippy::too_many_arguments)]
    fn cat_top(&self, g: &Game, c: Vec2, r: f32, sq: f32, body: Color, dark: Color, pw: bool, munching: bool, moving: bool) {
        let back = g.player.fy < 0;
        // repère écran : x à droite, y vers le bas ; léger dandinement en marchant
        let bob = if moving { (g.time * 14.0).sin() * 0.04 } else { 0.0 };
        let l = |x: f32, y: f32| vec2(c.x + x * r * sq, c.y + (y + bob) * r / sq);
        let ell = |x: f32, y: f32, rx: f32, ry: f32, col: Color| {
            let p = l(x, y);
            draw_ellipse(p.x, p.y, rx * r * sq, ry * r / sq, 0.0, col);
        };
        let tri = |p: [(f32, f32); 3], col: Color| draw_triangle(l(p[0].0, p[0].1), l(p[1].0, p[1].1), l(p[2].0, p[2].1), col);
        let ink = Color::new(0.08, 0.05, 0.14, 1.0);
        let pink = Color::new(1.0, 0.55, 0.68, 1.0);
        let wcol = Color::new(1.0, 1.0, 1.0, 0.75);
        let wig = if moving { (g.time * 12.0).sin() * 0.05 } else { 0.0 };
        let open = if munching { (g.time * 30.0).sin() * 0.5 + 0.5 } else { 0.0 };

        // oreilles pointues (de dos : on voit l'arrière, sans le rose)
        for sd in [-1.0f32, 1.0] {
            tri([(sd * 0.22, -0.62), (sd * 0.78, -0.3), (sd * (0.68 + wig), -1.2)], dark);
            if back {
                tri([(sd * 0.3, -0.6), (sd * 0.7, -0.36), (sd * (0.63 + wig), -1.02)], body);
            } else {
                tri([(sd * 0.32, -0.58), (sd * 0.66, -0.38), (sd * (0.62 + wig), -0.98)], pink);
            }
        }
        // moustaches qui dépassent sur les côtés (derrière la tête quand il est de dos)
        let whiskers = |front: bool| {
            for sd in [-1.0f32, 1.0] {
                for (y0, x1, y1) in [(0.18, 1.4, -0.02), (0.26, 1.45, 0.24), (0.34, 1.32, 0.5)] {
                    let x0 = if front { 0.25 } else { 0.6 };
                    let (p0, p1) = (l(sd * x0, y0), l(sd * x1, y1));
                    draw_line(p0.x, p0.y, p1.x, p1.y, (self.s * 0.025).max(1.0), wcol);
                }
            }
        };
        if back {
            whiskers(false);
        }
        // tête (joues un peu gonflées quand il mâche)
        let cheek = 1.0 + 0.08 * open;
        ell(0.0, 0.02, 0.84 * cheek, 0.8, dark);
        ell(-0.03, -0.02, 0.76 * cheek, 0.72, body);
        ell(-0.3, -0.36, 0.14, 0.1, Color::new(1.0, 1.0, 1.0, 0.5));

        if back {
            // arrière de la tête : rayures de chat tigré
            for (x, len) in [(-0.28f32, 0.32), (0.0, 0.42), (0.28, 0.32)] {
                let (p0, p1) = (l(x, -0.62), l(x * 0.85, -0.62 + len));
                draw_line(p0.x, p0.y, p1.x, p1.y, (self.s * 0.05).max(1.0), rgba(dark, 0.9));
            }
            // petite nuque plus foncée
            ell(0.0, 0.55, 0.38, 0.12, rgba(dark, 0.6));
        } else {
            // visage : yeux, museau, nez, bouche, moustaches
            let eye_col = if pw { Color::new(1.0, 0.45, 0.2, 1.0) } else { Color::new(0.85, 1.0, 0.35, 1.0) };
            for sd in [-1.0f32, 1.0] {
                ell(sd * 0.32, -0.14, 0.17, 0.14, eye_col);
                ell(sd * 0.32, -0.14, 0.04, 0.12, ink);
                let h = l(sd * 0.32 - 0.06, -0.2);
                draw_circle(h.x, h.y, r * 0.035, WHITE);
            }
            ell(-0.17, 0.3, 0.2, 0.15, body);
            ell(0.17, 0.3, 0.2, 0.15, body);
            tri([(-0.1, 0.12), (0.1, 0.12), (0.0, 0.22)], pink);
            if open > 0.05 || moving {
                let o = if munching { open } else { (g.time * 14.0).sin().max(0.0) * 0.5 };
                ell(0.0, 0.38 + 0.05 * o, 0.12, 0.03 + 0.1 * o, ink);
            }
            if munching {
                for sd in [-1.0f32, 1.0] {
                    ell(sd * 0.48, 0.22, 0.14, 0.11, Color::new(1.0, 0.55, 0.6, 0.5));
                }
                let m = l(0.0, 0.42 + 0.06 * open);
                draw_circle(m.x, m.y, r * 0.09 * (0.6 + 0.4 * open), g.munch_col);
            }
            whiskers(true);
        }
    }

    fn draw_segment(&self, g: &Game, i: usize, glow: bool) {
        let p = g.seg_pos(i);
        let (a, b) = (g.cat.hist[i], g.cat.hist[i - 1]);
        let mut dx = (b.0 - a.0) as f32;
        if dx > 1.0 {
            dx -= g.maze.w as f32;
        } else if dx < -1.0 {
            dx += g.maze.w as f32;
        }
        let dy = (b.1 - a.1) as f32;
        let fwd = if dx == 0.0 && dy == 0.0 { vec2(1.0, 0.0) } else { vec2(dx, dy).normalize() };
        let side = vec2(-fwd.y, fwd.x);
        let hue = seg_hue(i);
        let r = self.s * ENT_SCALE * 0.36 * (1.0 + 0.07 * (g.time * 10.0 - i as f32 * 0.8).sin());
        let col = hsl_to_rgb(hue, 1.0, if g.power > 0.0 { 0.75 } else { 0.62 });
        for c in self.copies(g, p) {
            if glow {
                self.glow_at(c, r * 2.6, rgba(col, 0.45));
                continue;
            }
            let leg = hsl_to_rgb(hue, 0.8, 0.4);
            let wob = (g.time * 16.0 + i as f32 * 1.3).sin() * r * 0.25;
            for sd in [-1.0, 1.0] {
                let a = c + side * sd * r * 0.7;
                let b = c + side * sd * r * 1.15 + fwd * wob * sd;
                draw_line(a.x, a.y, b.x, b.y, self.s * 0.06, leg);
            }
            self.orb(c, r, col, hsl_to_rgb(hue, 0.9, 0.3));
        }
    }

    fn draw_head(&self, g: &Game, glow: bool) {
        if g.cat.dead {
            return;
        }
        let h = &g.cat.head;
        let p = g.pos(h);
        let r = self.s * ENT_SCALE * 0.48;
        let stunned = g.cat.stun > 0.0;
        let scared = g.power > 0.0 && !stunned && g.state == State::Play;
        let blink = scared && g.power < 1.2 && ((g.time * 8.0) as i32) % 2 == 0;
        let col = if stunned {
            Color::new(0.54, 0.48, 0.6, 1.0)
        } else if scared {
            if blink { WHITE } else { Color::new(1.0, 0.62, 0.8, 1.0) }
        } else {
            Color::new(1.0, 0.18, 0.43, 1.0)
        };
        let f = vec2(h.fx as f32, h.fy as f32);
        let f = if f.length() == 0.0 { vec2(1.0, 0.0) } else { f };
        let sd = vec2(-f.y, f.x);
        let ink = Color::new(0.08, 0.0, 0.1, 1.0);
        for c in self.copies(g, p) {
            let l = |a: f32, b: f32| c + f * a + sd * b;
            if glow {
                self.glow_at(c, r * 3.0, rgba(col, 0.6));
                for s in [-1.0, 1.0] {
                    let wob = (g.time * 9.0 + s).sin() * r * 0.18;
                    let tip = l(r * 1.25, s * r * 0.9 + wob);
                    self.glow_at(tip, self.s * 0.3, Color::new(1.0, 0.88, 0.4, 0.6));
                }
                continue;
            }
            // antennes
            for s in [-1.0, 1.0] {
                let wob = (g.time * 9.0 + s).sin() * r * 0.18;
                let (p0, p1, p2) = (l(r * 0.3, s * r * 0.45), l(r * 0.9, s * r * 0.95 + wob), l(r * 1.25, s * r * 0.9 + wob));
                let mut prev = p0;
                for k in 1..=8 {
                    let t = k as f32 / 8.0;
                    let q = p0 * (1.0 - t) * (1.0 - t) + p1 * 2.0 * t * (1.0 - t) + p2 * t * t;
                    draw_line(prev.x, prev.y, q.x, q.y, self.s * 0.06, col);
                    prev = q;
                }
                draw_circle(p2.x, p2.y, self.s * 0.08, Color::new(1.0, 0.88, 0.4, 1.0));
            }
            // tête
            let dark = if stunned { Color::new(0.23, 0.19, 0.27, 1.0) } else { Color::new(0.48, 0.0, 0.19, 1.0) };
            self.orb(c, r, col, dark);
            // mandibules
            let m = (g.time * 14.0).sin() * 0.12;
            for s in [-1.0, 1.0] {
                let a = l(r * 0.8, s * r * 0.38);
                let b = l(r * 1.18, s * r * (0.12 + m));
                draw_line(a.x, a.y, b.x, b.y, self.s * 0.08, ink);
            }
            // yeux
            for s in [-1.0, 1.0] {
                let e = l(r * 0.3, s * r * 0.36);
                draw_circle(e.x, e.y, r * 0.24, WHITE);
                if stunned {
                    let k = r * 0.12;
                    draw_line(e.x - k, e.y - k, e.x + k, e.y + k, self.s * 0.05, ink);
                    draw_line(e.x - k, e.y + k, e.x + k, e.y - k, self.s * 0.05, ink);
                } else {
                    let q = e + f * if scared { -r * 0.08 } else { r * 0.09 };
                    draw_circle(q.x, q.y, r * 0.12, ink);
                }
                if !stunned && !scared {
                    let (a, b) = (l(r * 0.12, s * r * 0.64), l(r * 0.52, s * r * 0.22));
                    draw_line(a.x, a.y, b.x, b.y, self.s * 0.06, ink);
                }
            }
            if stunned {
                for k in 0..3 {
                    let a = g.time * 5.0 + k as f32 * TAU / 3.0;
                    star(vec2(c.x + a.cos() * r * 0.9, c.y - r * 0.9 + a.sin() * r * 0.35), self.s * 0.13, Color::new(1.0, 0.88, 0.4, 1.0));
                }
            }
        }
    }

    fn draw_drone(&self, g: &Game, d: &Drone, glow: bool) {
        let p = g.pos(&d.e);
        let r = self.s * ENT_SCALE * 0.4;
        let blink = (d.scared && g.power < 1.4 || d.calm > 0.0) && ((g.time * 8.0) as i32) % 2 == 0;
        let col = if d.calm > 0.0 {
            if blink { Color::new(0.6, 0.7, 1.0, 1.0) } else { DRONE_COLORS[d.kind] }
        } else if d.scared {
            if blink { WHITE } else { Color::new(0.24, 0.42, 1.0, 1.0) }
        } else {
            DRONE_COLORS[d.kind]
        };
        let pp = g.pos(&g.player);
        let look = (pp - p).normalize_or_zero() * if d.scared { -1.0 } else { 1.0 };
        for c in self.copies(g, p) {
            if glow {
                self.glow_at(c, r * 2.8, rgba(col, 0.55));
                continue;
            }
            let rot = g.time * if d.scared { 1.5 } else { 3.0 } * if d.kind % 2 == 1 { -1.0 } else { 1.0 };
            let pts: Vec<Vec2> = (0..16)
                .map(|k| {
                    let a = k as f32 * TAU / 16.0 + rot;
                    let rr = if k % 2 == 1 { r * 0.68 } else { r * if d.scared { 0.8 } else { 1.0 } };
                    c + vec2(a.cos(), a.sin()) * rr
                })
                .collect();
            for k in 0..16 {
                draw_triangle(c, pts[k], pts[(k + 1) % 16], col);
            }
            draw_circle(c.x, c.y, r * 0.42, WHITE);
            let q = c + look * r * 0.16;
            draw_circle(q.x, q.y, r * if d.scared { 0.12 } else { 0.2 }, Color::new(0.07, 0.0, 0.1, 1.0));
        }
    }

    /* ---------- interface ---------- */

    fn draw_hud(&self, g: &Game) {
        let s = self.s;
        let f = (s * 0.62).max(11.0);
        let (y1, y2) = (self.hud_top + self.hud_h * 0.32, self.hud_top + self.hud_h * 0.75);
        let (l, r, c) = (self.ox, self.ox + self.mw, self.ox + self.mw / 2.0);
        let hue = g.maze.hue / 360.0;
        self.text(&format!("{:06}", g.score), l, y1, f, WHITE, Align::Left, true);
        self.text(&format!("NIVEAU {}", g.level), c, y1, f, hsl_to_rgb(hue, 1.0, 0.72), Align::Center, true);
        let rc = if g.new_record { NEON_GOLD } else { Color::new(0.6, 0.57, 0.79, 1.0) };
        self.text(&format!("RECORD {:06}", g.record), r, y1, f * 0.8, rc, Align::Right, g.new_record);
        // vies
        self.additive(true);
        for i in 0..g.lives.min(8) {
            self.glow_at(vec2(l + s * 0.3 + i as f32 * s * 0.75, y2), s * 0.6, rgba(MINT, 0.4));
        }
        self.additive(false);
        for i in 0..g.lives.min(8) {
            draw_circle(l + s * 0.3 + i as f32 * s * 0.75, y2, s * 0.26, MINT);
        }
        // anneaux
        let mut txt = format!("ANNEAUX {}", g.cat.n());
        if !g.loose.is_empty() {
            txt.push_str(&format!("   LIBRES {}", g.loose.len()));
        }
        self.text(&txt, r, y2, f * 0.7, Color::new(1.0, 0.48, 0.64, 1.0), Align::Right, false);
        // barre d'invincibilité ou nom du labyrinthe
        if g.power > 0.0 {
            let (w, h) = (self.mw * 0.3, s * 0.2);
            let x = c - w / 2.0;
            draw_rectangle(x, y2 - h / 2.0, w, h, rgba(NEON_GOLD, 0.15));
            self.additive(true);
            self.glow_at(vec2(c, y2), w * 0.4, rgba(NEON_GOLD, 0.25));
            self.additive(false);
            draw_rectangle(x, y2 - h / 2.0, w * (g.power / g.power_dur()).min(1.0), h, NEON_GOLD);
        } else {
            self.text(g.maze.name, c, y2, f * 0.6, Color::new(1.0, 1.0, 1.0, 0.45), Align::Center, false);
        }
    }

    fn veil(&self, a: f32) {
        draw_rectangle(self.ox, self.oy, self.mw, self.mh, Color::new(BG.r, BG.g, BG.b, a));
    }

    fn draw_overlay(&self, g: &Game, muted: bool) {
        let (c, m) = (self.ox + self.mw / 2.0, self.oy + self.mh / 2.0);
        let big = (self.mw / 11.0).min(84.0);
        let small = (self.mw / 52.0).clamp(11.0, 22.0);
        let t = g.time;
        match g.state {
            State::Title => {
                self.veil(0.55);
                let h = (t * 0.1) % 1.0;
                self.text("CHENILLE", c, m - big * 2.0, big, hsl_to_rgb(h, 1.0, 0.65), Align::Center, true);
                self.text("NÉON", c, m - big * 0.95, big, hsl_to_rgb((h + 0.17) % 1.0, 1.0, 0.65), Align::Center, true);
                let lines: [(&str, Color); 5] = [
                    ("Mange les anneaux de la chenille : chacun te rend invincible.", WHITE),
                    ("Croque un anneau du milieu pour la COUPER : la queue tombe en boules libres.", Color::new(1.0, 0.82, 0.48, 1.0)),
                    ("Attention, sa tête récupère les boules libres et mange les arbres pour grandir !", Color::new(1.0, 0.82, 0.48, 1.0)),
                    ("Sa tête te dévore… sauf si tu es invincible : alors tu l'assommes.", Color::new(1.0, 0.48, 0.64, 1.0)),
                    ("Évite les spores. Mange tous les anneaux pour passer au niveau suivant.", Color::new(0.79, 0.72, 1.0, 1.0)),
                ];
                let y0 = m + big * 0.1;
                for (i, (s, col)) in lines.iter().enumerate() {
                    self.text(s, c, y0 + i as f32 * small * 1.75, small, *col, Align::Center, false);
                }
                let y = y0 + small * 10.0;
                self.text("Flèches / ZQSD / WASD   ·   P pause   ·   M son   ·   F11 plein écran   ·   Échap quitter", c, y, small * 0.8, Color::new(1.0, 1.0, 1.0, 0.55), Align::Center, false);
                if pad::kind().is_some() {
                    let help = format!(
                        "Manette : stick ou pavé directionnel   ·   {} pause   ·   {} son",
                        pad::name(B::Start),
                        if pad::kind() == Some(pad::Kind::PlayStation) { "Create" } else { "Select" }
                    );
                    self.text(&help, c, y + small * 1.1, small * 0.8, Color::new(1.0, 1.0, 1.0, 0.55), Align::Center, false);
                }
                if ((t * 2.0) as i32) % 2 == 0 {
                    let go = match pad::kind() {
                        Some(_) => format!("ENTRÉE  OU  {}  POUR  JOUER", pad::name(B::Cross).to_uppercase()),
                        None => "ENTRÉE  OU  ESPACE  POUR  JOUER".to_string(),
                    };
                    self.text(&go, c, y + small * 2.3, small * 1.15, MINT, Align::Center, true);
                }
                if g.record > 0 {
                    self.text(&format!("RECORD  {}", g.record), c, y + small * 4.3, small, NEON_GOLD, Align::Center, false);
                }
            }
            State::Ready => {
                let hue = g.maze.hue / 360.0;
                self.text(&format!("NIVEAU {}", g.level), c, m - big * 0.6, big * 0.75, hsl_to_rgb(hue, 1.0, 0.7), Align::Center, true);
                self.text(g.maze.name, c, m + big * 0.15, small * 1.3, WHITE, Align::Center, false);
                self.text("PRÊT ?", c, m + big * 0.8, big * 0.45, MINT, Align::Center, true);
            }
            State::Clear => {
                self.text("NIVEAU TERMINÉ !", c, m - big * 0.3, big * 0.6, NEON_GOLD, Align::Center, true);
            }
            State::GameOver => {
                self.veil(0.65);
                self.text("PARTIE TERMINÉE", c, m - big, big * 0.7, Color::new(1.0, 0.18, 0.43, 1.0), Align::Center, true);
                self.text(&format!("SCORE  {}", g.score), c, m, big * 0.5, WHITE, Align::Center, true);
                if g.new_record {
                    self.text("NOUVEAU RECORD !", c, m + big * 0.75, big * 0.4, hsl_to_rgb((t * 0.33) % 1.0, 1.0, 0.65), Align::Center, true);
                }
                if g.state_t > 1.0 && ((t * 2.0) as i32) % 2 == 0 {
                    let again = match pad::kind() {
                        Some(_) => format!("ENTRÉE OU {} POUR REJOUER", pad::name(B::Cross).to_uppercase()),
                        None => "ENTRÉE POUR REJOUER".to_string(),
                    };
                    self.text(&again, c, m + big * 1.6, small * 1.15, MINT, Align::Center, true);
                }
            }
            _ => {}
        }
        if g.paused {
            self.veil(0.6);
            self.text("PAUSE", c, m, big * 0.8, WHITE, Align::Center, true);
            let resume = match pad::kind() {
                Some(_) => format!("P, Échap, {} ou {} pour reprendre", pad::name(B::Start), pad::name(B::Cross)),
                None => "P ou Échap pour reprendre".to_string(),
            };
            self.text(&resume, c, m + big * 0.8, small, Color::new(1.0, 1.0, 1.0, 0.7), Align::Center, false);
        }
        if g.auto {
            let a = 0.55 + 0.25 * (g.time * 3.0).sin();
            self.text("PILOTE AUTOMATIQUE  ·  Échap pour quitter", self.ox + self.mw / 2.0, self.oy + self.mh + self.s * 0.5, small * 0.8, Color::new(0.3, 1.0, 0.77, a), Align::Center, false);
        }
        if g.cheat {
            self.text("TRICHE : SANS SPORES", self.ox, self.oy + self.mh + self.s * 0.5, small * 0.8, Color::new(1.0, 0.4, 0.4, 0.7), Align::Left, false);
        }
        if muted {
            self.text("SON COUPÉ", self.ox + self.mw, self.oy + self.mh + self.s * 0.5, small * 0.8, Color::new(1.0, 1.0, 1.0, 0.5), Align::Right, false);
        }
    }
}

fn star(c: Vec2, r: f32, col: Color) {
    let pts: Vec<Vec2> = (0..10)
        .map(|k| {
            let a = k as f32 * PI / 5.0 - PI / 2.0;
            let rr = if k % 2 == 1 { r * 0.45 } else { r };
            c + vec2(a.cos(), a.sin()) * rr
        })
        .collect();
    for k in 0..10 {
        draw_triangle(c, pts[k], pts[(k + 1) % 10], col);
    }
}
