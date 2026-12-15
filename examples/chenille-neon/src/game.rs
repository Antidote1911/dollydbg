//! Logique du jeu : déplacements sur grille, chenille, spores, arbres, score.

use crate::maze::Maze;
use crate::sfx::Snd;
use macroquad::prelude::*;
use macroquad::rand::gen_range;
use std::collections::VecDeque;
use std::path::PathBuf;

pub const DIRS: [(i32, i32); 4] = [(1, 0), (-1, 0), (0, 1), (0, -1)];
pub const MINT: Color = Color::new(0.30, 1.0, 0.77, 1.0);
pub const NEON_GOLD: Color = Color::new(1.0, 0.85, 0.29, 1.0);
pub const DRONE_COLORS: [Color; 3] = [
    Color::new(1.0, 0.30, 0.37, 1.0),
    Color::new(1.0, 0.65, 0.24, 1.0),
    Color::new(0.75, 0.36, 1.0, 1.0),
];

/* ---------- distances de contact (en cases), adaptées à la taille des sprites ---------- */
const RING_R: f32 = 0.62; // le joueur croque un anneau
const ITEM_R: f32 = 0.55; // le joueur mange une boule libre ou un arbre
const ABSORB_R: f32 = 0.5; // la tête récupère une boule ou un arbre
const HEAD_R: f32 = 0.68; // la tête touche le joueur
const DRONE_R: f32 = 0.62; // une spore touche le joueur
/// à la fin de l'invincibilité, les spores effrayées mettent ce temps (s) à redevenir dangereuses
const DRONE_CALM: f32 = 0.7;

/* ---------- réglages de difficulté ---------- */
/// valeur d'une boule (attachée ou libre) = BALL_POINTS × niveau ;
/// la même valeur est retirée quand la chenille récupère une de ses boules
pub const BALL_POINTS: u32 = 100;
/// vitesse du joueur (cases/s) au niveau 1, gain par niveau, maximum
pub const PLAYER_BASE_SPEED: f32 = 7.0;
pub const PLAYER_SPEED_PER_LEVEL: f32 = 0.25;
pub const PLAYER_MAX_SPEED: f32 = 11.0;
/// vitesse de la tête (cases/s) au niveau 1
pub const HEAD_BASE_SPEED: f32 = 3.2;
/// gain de vitesse par niveau
pub const HEAD_SPEED_PER_LEVEL: f32 = 0.5;
/// gain de vitesse pour chaque anneau perdu dans le niveau
pub const HEAD_SPEED_PER_LOST_RING: f32 = 0.09;
pub const HEAD_MAX_SPEED: f32 = 10.0;
/// vitesse des spores au niveau 1, gain par niveau, maximum
pub const DRONE_BASE_SPEED: f32 = 4.2;
pub const DRONE_SPEED_PER_LEVEL: f32 = 0.35;
pub const DRONE_MAX_SPEED: f32 = 9.0;
/// durées de grignotage (secondes) pendant lesquelles le joueur est immobile
pub const MUNCH_RING: f32 = 0.6;
pub const MUNCH_ORB: f32 = 0.3;
pub const MUNCH_TREE: f32 = 0.8;
/// après une bouchée, le joueur digère : il ne peut croquer un anneau encore attaché
/// que s'il est DEVANT lui (dans sa direction de marche). Ça évite de rester coincé
/// quand le corps passe sur lui, sans l'empêcher de dévorer la chenille en avançant.
/// Les boules libres et les arbres restent toujours mangeables.
pub const DIGEST: f32 = 0.5;

pub fn seg_hue(i: usize) -> f32 {
    ((335 + i * 7) % 360) as f32 / 360.0
}

/* ---------------------------------------------------------------- */
/* Entité qui se déplace de case en case                            */
/* ---------------------------------------------------------------- */

#[derive(Clone, Copy, Default, Debug)]
pub struct Ent {
    pub x: i32,
    pub y: i32,
    pub tx: i32,
    pub ty: i32,
    pub t: f32,
    pub dx: i32,
    pub dy: i32,
    pub ldx: i32,
    pub ldy: i32,
    pub fx: i32,
    pub fy: i32,
}

impl Ent {
    pub fn at(p: (i32, i32)) -> Ent {
        Ent { x: p.0, y: p.1, tx: p.0, ty: p.1, fx: 1, ..Default::default() }
    }
    pub fn moving(&self) -> bool {
        self.dx != 0 || self.dy != 0
    }
}

fn set_move(m: &Maze, e: &mut Ent, d: (i32, i32)) {
    e.dx = d.0;
    e.dy = d.1;
    e.fx = d.0;
    e.fy = d.1;
    e.tx = m.wrap_x(e.x + d.0);
    e.ty = e.y + d.1;
    e.t = 0.0;
}

fn reverse(e: &mut Ent) {
    if !e.moving() {
        return;
    }
    std::mem::swap(&mut e.x, &mut e.tx);
    std::mem::swap(&mut e.y, &mut e.ty);
    e.t = 1.0 - e.t;
    e.dx = -e.dx;
    e.dy = -e.dy;
    e.fx = e.dx;
    e.fy = e.dy;
}

/// Avance de `dist` cases ; `decide` est appelé à chaque centre de case.
fn move_ent<F: FnMut(&mut Ent)>(e: &mut Ent, mut dist: f32, mut decide: F) {
    for _ in 0..12 {
        if dist <= 1e-6 {
            break;
        }
        if !e.moving() {
            decide(e);
            if !e.moving() {
                break;
            }
            continue;
        }
        let s = dist.min(1.0 - e.t);
        e.t += s;
        dist -= s;
        if e.t >= 1.0 - 1e-5 {
            e.x = e.tx;
            e.y = e.ty;
            e.t = 0.0;
            e.ldx = e.dx;
            e.ldy = e.dy;
            e.dx = 0;
            e.dy = 0;
            decide(e);
        }
    }
}

pub fn lerp_wrap(w: i32, a: (i32, i32), b: (i32, i32), t: f32) -> Vec2 {
    let wf = w as f32;
    let mut dx = (b.0 - a.0) as f32;
    if dx > 1.0 {
        dx -= wf;
    } else if dx < -1.0 {
        dx += wf;
    }
    let mut x = a.0 as f32 + dx * t;
    if x < -0.5 {
        x += wf;
    } else if x > wf - 0.5 {
        x -= wf;
    }
    vec2(x, a.1 as f32 + (b.1 - a.1) as f32 * t)
}

fn pick<F: Fn((i32, i32)) -> f32>(list: &[(i32, i32)], score: F, max: bool) -> (i32, i32) {
    let mut best = list[0];
    let mut bv = if max { f32::MIN } else { f32::MAX };
    for &d in list {
        let v = score(d) + gen_range(0.0, 0.01);
        if (max && v > bv) || (!max && v < bv) {
            bv = v;
            best = d;
        }
    }
    best
}

fn rnd<T: Copy>(list: &[T]) -> T {
    list[gen_range(0, list.len() as i32) as usize]
}

/* ---------------------------------------------------------------- */

#[derive(PartialEq, Clone, Copy, Debug)]
pub enum State {
    Title,
    Ready,
    Play,
    Dying,
    Clear,
    GameOver,
}

#[derive(PartialEq, Clone, Copy, Debug)]
pub enum DState {
    Home,
    Out,
    Dead,
}

pub struct Drone {
    pub e: Ent,
    pub kind: usize,
    pub st: DState,
    pub wait: f32,
    pub scared: bool,
    /// temps de récupération après l'invincibilité : la spore ne mord pas encore
    pub calm: f32,
}

pub struct Cat {
    pub head: Ent,
    /// hist[0] = case actuelle de la tête, hist[i] = case de l'anneau i
    pub hist: VecDeque<(i32, i32)>,
    pub len0: usize,
    pub stun: f32,
    pub dead: bool,
}

impl Cat {
    pub fn n(&self) -> usize {
        self.hist.len() - 1
    }
}

pub struct Loose {
    pub p: Vec2,
    pub born: f32,
    pub ph: f32,
}

pub struct Tree {
    pub x: i32,
    pub y: i32,
    pub age: f32,
}

impl Tree {
    pub const GROW: f32 = 0.8;
    pub fn p(&self) -> Vec2 {
        vec2(self.x as f32, self.y as f32)
    }
}

pub struct Particle {
    pub p: Vec2,
    pub v: Vec2,
    pub life: f32,
    pub color: Color,
    pub size: f32,
}

pub struct FText {
    pub p: Vec2,
    pub s: String,
    pub life: f32,
    pub color: Color,
}

pub struct Game {
    pub maze: Maze,
    pub state: State,
    pub state_t: f32,
    pub paused: bool,
    pub level: u32,
    pub score: u32,
    pub lives: u32,
    next_life: u32,
    pub record: u32,
    pub new_record: bool,
    pub player: Ent,
    pub want: Option<(i32, i32)>,
    pub cat: Cat,
    pub drones: Vec<Drone>,
    pub loose: Vec<Loose>,
    pub trees: Vec<Tree>,
    tree_t: f32,
    pub power: f32,
    pub combo: u32,
    drone_combo: u32,
    tick_t: f32,
    pub particles: Vec<Particle>,
    pub texts: Vec<FText>,
    pub shake: f32,
    pub time: f32,
    bfs: Vec<i16>,
    bfs_key: i32,
    pub sounds: Vec<Snd>,
    /// false pendant les tests : le fichier de record du joueur n'est jamais touché
    pub persist: bool,
    /// temps de grignotage restant (le joueur est immobile)
    pub munch: f32,
    pub munch_max: f32,
    pub munch_col: Color,
    pub digest: f32,
    /// mode triche (--cheat) : pas de spores, seule la chenille reste
    pub cheat: bool,
    /// dernière direction horizontale du joueur (-1 gauche, 1 droite) : sens du profil
    pub face_x: i32,
    /// pilote automatique (--auto) : le jeu joue tout seul
    pub auto: bool,
    /// niveau de départ des parties (--niveau N)
    pub first_level: u32,
}

/* ---------- record : uniquement augmenté, jamais effacé ---------- */
fn record_path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))?;
    Some(base.join("chenille-neon").join("record.txt"))
}

pub fn load_record() -> u32 {
    record_path()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(0)
}

impl Game {
    pub fn new() -> Game {
        let maze = Maze::load(1);
        let c = maze.c;
        let p = maze.p;
        Game {
            maze,
            state: State::Title,
            state_t: 0.0,
            paused: false,
            level: 1,
            score: 0,
            lives: 3,
            next_life: 10000,
            record: load_record(),
            new_record: false,
            player: Ent::at(p),
            want: None,
            cat: Cat { head: Ent::at(c), hist: (0..13).map(|_| c).collect(), len0: 12, stun: 0.0, dead: false },
            drones: vec![],
            loose: vec![],
            trees: vec![],
            tree_t: 3.0,
            power: 0.0,
            combo: 0,
            drone_combo: 0,
            tick_t: 0.0,
            particles: vec![],
            texts: vec![],
            shake: 0.0,
            time: 0.0,
            bfs: vec![],
            bfs_key: -1,
            sounds: vec![],
            persist: true,
            munch: 0.0,
            munch_max: 1.0,
            munch_col: WHITE,
            digest: 0.0,
            cheat: false,
            face_x: -1,
            auto: false,
            first_level: 1,
        }
    }

    pub fn save_record(&self) {
        if !self.persist {
            return;
        }
        if let Some(p) = record_path() {
            if self.record > load_record() {
                if let Some(dir) = p.parent() {
                    let _ = std::fs::create_dir_all(dir);
                }
                let _ = std::fs::write(&p, self.record.to_string());
            }
        }
    }

    /* ---------- réglages ---------- */
    fn lv(&self) -> f32 {
        (self.level - 1) as f32
    }
    fn player_speed(&self) -> f32 {
        (PLAYER_BASE_SPEED + PLAYER_SPEED_PER_LEVEL * self.lv()).min(PLAYER_MAX_SPEED)
    }
    fn head_speed(&self) -> f32 {
        (HEAD_BASE_SPEED + HEAD_SPEED_PER_LEVEL * self.lv()
            + HEAD_SPEED_PER_LOST_RING * (self.cat.len0 as f32 - self.cat.n() as f32).max(0.0))
            .min(HEAD_MAX_SPEED)
    }
    fn drone_speed(&self) -> f32 {
        (DRONE_BASE_SPEED + DRONE_SPEED_PER_LEVEL * self.lv()).min(DRONE_MAX_SPEED)
    }
    fn chase_prob(&self) -> f32 {
        (0.6 + 0.04 * self.level as f32).min(0.92)
    }
    pub fn power_dur(&self) -> f32 {
        (5.0 - 0.3 * self.lv()).max(2.2)
    }
    /// points d'une boule de chenille (attachée ou libre), selon le niveau
    pub fn ball_value(&self) -> u32 {
        BALL_POINTS * self.level
    }

    /* ---------- positions ---------- */
    pub fn pos(&self, e: &Ent) -> Vec2 {
        lerp_wrap(self.maze.w, (e.x, e.y), (e.tx, e.ty), e.t)
    }
    pub fn seg_pos(&self, i: usize) -> Vec2 {
        lerp_wrap(self.maze.w, self.cat.hist[i], self.cat.hist[i - 1], self.cat.head.t)
    }
    fn d2(&self, a: Vec2, b: Vec2) -> f32 {
        let w = self.maze.w as f32;
        let mut dx = (a.x - b.x).abs();
        if dx > w / 2.0 {
            dx = w - dx;
        }
        let dy = a.y - b.y;
        dx * dx + dy * dy
    }
    fn wdist(&self, ax: i32, ay: i32, bx: i32, by: i32) -> f32 {
        let w = self.maze.w;
        let mut dx = (self.maze.wrap_x(ax) - self.maze.wrap_x(bx)).abs();
        dx = dx.min(w - dx);
        let dy = ay - by;
        (dx * dx + dy * dy) as f32
    }
    fn player_tile(&self) -> (i32, i32) {
        if self.player.t < 0.5 {
            (self.player.x, self.player.y)
        } else {
            (self.player.tx, self.player.ty)
        }
    }

    /* ---------- distances réelles depuis le joueur ---------- */
    fn compute_bfs(&mut self, sx: i32, sy: i32) {
        let (w, h) = (self.maze.w, self.maze.h);
        self.bfs = vec![-1; (w * h) as usize];
        let mut q = VecDeque::new();
        self.bfs[(sy * w + sx) as usize] = 0;
        q.push_back((sx, sy));
        while let Some((x, y)) = q.pop_front() {
            let cur = self.bfs[(y * w + x) as usize];
            for (dx, dy) in DIRS {
                if self.maze.blocked(x, y, (dx, dy)) {
                    continue;
                }
                let (nx, ny) = (self.maze.wrap_x(x + dx), y + dy);
                let ni = (ny * w + nx) as usize;
                if self.bfs[ni] < 0 {
                    self.bfs[ni] = cur + 1;
                    q.push_back((nx, ny));
                }
            }
        }
    }
    fn bfs_at(&self, x: i32, y: i32) -> f32 {
        if self.bfs.is_empty() || y < 0 || y >= self.maze.h {
            return 999.0;
        }
        let v = self.bfs[(y * self.maze.w + self.maze.wrap_x(x)) as usize];
        if v < 0 {
            999.0
        } else {
            v as f32
        }
    }

    fn options(&self, e: &Ent) -> Vec<(i32, i32)> {
        let free: Vec<(i32, i32)> =
            DIRS.iter().copied().filter(|d| !self.maze.blocked(e.x, e.y, *d)).collect();
        let fwd: Vec<(i32, i32)> =
            free.iter().copied().filter(|d| !(d.0 == -e.ldx && d.1 == -e.ldy)).collect();
        if fwd.is_empty() {
            free
        } else {
            fwd
        }
    }

    /* ---------- décisions aux carrefours ---------- */
    fn player_arrive(&self, e: &mut Ent) {
        if let Some(w) = self.want {
            if !self.maze.blocked(e.x, e.y, w) {
                set_move(&self.maze, e, w);
                return;
            }
        }
        if (e.ldx != 0 || e.ldy != 0) && !self.maze.blocked(e.x, e.y, (e.ldx, e.ldy)) {
            set_move(&self.maze, e, (e.ldx, e.ldy));
        }
    }

    fn cat_arrive(&mut self, e: &mut Ent) {
        let n = self.cat.n();
        self.cat.hist.push_front((e.x, e.y));
        self.cat.hist.truncate(n + 1);
        let list = self.options(e);
        // la tête évite son propre corps (comme un serpent) : pendant le prochain pas,
        // les anneaux 1..n-1 restent sur leurs cases ; seule la case du dernier se libère.
        // Si toutes les sorties sont bloquées, elle passe quand même à travers.
        let free: Vec<(i32, i32)> = list
            .iter()
            .copied()
            .filter(|d| {
                let t = (self.maze.wrap_x(e.x + d.0), e.y + d.1);
                !self.cat.hist.iter().skip(1).take(n.saturating_sub(1)).any(|&h| h == t)
            })
            .collect();
        let list = if free.is_empty() { list } else { free };
        if list.is_empty() {
            return;
        }
        let d = if self.state != State::Play {
            rnd(&list)
        } else if self.power > 0.0 {
            if gen_range(0.0, 1.0) < 0.8 {
                pick(&list, |o| self.bfs_at(e.x + o.0, e.y + o.1), true)
            } else {
                rnd(&list)
            }
        } else if (!self.loose.is_empty() || !self.trees.is_empty()) && gen_range(0.0, 1.0) < 0.3 {
            // va chercher la nourriture la plus proche : boule libre ou arbre
            let mut targets: Vec<(i32, i32)> =
                self.loose.iter().map(|l| (l.p.x.round() as i32, l.p.y.round() as i32)).collect();
            targets.extend(self.trees.iter().filter(|t| t.age > Tree::GROW).map(|t| (t.x, t.y)));
            if targets.is_empty() {
                rnd(&list)
            } else {
                let near = *targets
                    .iter()
                    .min_by(|a, b| {
                        self.wdist(e.x, e.y, a.0, a.1).partial_cmp(&self.wdist(e.x, e.y, b.0, b.1)).unwrap()
                    })
                    .unwrap();
                pick(&list, |o| self.wdist(e.x + o.0, e.y + o.1, near.0, near.1), false)
            }
        } else if gen_range(0.0, 1.0) < self.chase_prob() {
            pick(&list, |o| self.bfs_at(e.x + o.0, e.y + o.1), false)
        } else {
            rnd(&list)
        };
        set_move(&self.maze, e, d);
    }

    fn drone_arrive(&self, kind: usize, scared: bool, e: &mut Ent) {
        let list = self.options(e);
        if list.is_empty() {
            return;
        }
        let d = if scared || gen_range(0.0, 1.0) < 0.12 {
            rnd(&list)
        } else {
            let pt = self.player_tile();
            let (mut tx, mut ty) = pt;
            if kind == 1 {
                tx = pt.0 + self.player.fx * 4;
                ty = (pt.1 + self.player.fy * 4).clamp(0, self.maze.h - 1);
            } else if kind == 2 && self.wdist(e.x, e.y, pt.0, pt.1) < 36.0 {
                tx = 1;
                ty = self.maze.h - 2;
            }
            pick(&list, |o| self.wdist(e.x + o.0, e.y + o.1, tx, ty), false)
        };
        set_move(&self.maze, e, d);
    }

    /* ---------- parties et niveaux ---------- */
    fn set_state(&mut self, s: State) {
        self.state = s;
        self.state_t = 0.0;
    }

    pub fn new_game(&mut self) {
        self.score = 0;
        self.lives = 3;
        self.level = self.first_level.max(1);
        self.next_life = 10000;
        self.new_record = false;
        self.particles.clear();
        self.texts.clear();
        self.start_level();
        self.sounds.push(Snd::Start);
    }

    fn start_level(&mut self) {
        self.maze = Maze::load(self.level);
        let len = (8 + self.level * 2).min(26) as usize;
        let c = self.maze.c;
        self.cat = Cat { head: Ent::at(c), hist: (0..=len).map(|_| c).collect(), len0: len, stun: 0.0, dead: false };
        self.loose.clear();
        self.trees.clear();
        self.tree_t = 4.0;
        self.reset_positions();
        self.set_state(State::Ready);
    }

    fn reset_positions(&mut self) {
        self.player = Ent::at(self.maze.p);
        self.player.fx = -1;
        self.face_x = -1;
        self.want = None;
        let c = self.maze.c;
        let n = self.cat.n();
        self.cat.head = Ent::at(c);
        self.cat.hist = (0..=n).map(|_| c).collect();
        self.cat.stun = 0.0;
        self.drones.clear();
        let nd = if self.cheat { 0 } else { (1 + self.level / 2).min(3) as usize };
        for k in 0..nd {
            self.drones.push(Drone {
                e: Ent::at(self.maze.d),
                kind: k,
                st: DState::Home,
                wait: 4.0 + k as f32 * 5.0,
                scared: false,
                calm: 0.0,
            });
        }
        self.power = 0.0;
        self.combo = 0;
        self.drone_combo = 0;
        self.bfs_key = -1;
        self.munch = 0.0;
        self.digest = 0.0;
    }

    pub fn primary_action(&mut self) {
        if self.paused {
            self.paused = false;
            return;
        }
        if self.state == State::Title || (self.state == State::GameOver && self.state_t > 1.0) {
            self.new_game();
        }
    }

    pub fn toggle_pause(&mut self) {
        if self.state != State::Title && self.state != State::GameOver {
            self.paused = !self.paused;
        }
    }

    /* ---------- score & effets ---------- */
    fn add_score(&mut self, n: u32, pos: Option<Vec2>, color: Color, label: String) {
        self.score += n;
        if let Some(p) = pos {
            self.texts.push(FText { p, s: label, life: 1.1, color });
        }
        if self.score >= self.next_life {
            self.lives += 1;
            self.next_life += 15000;
            self.sounds.push(Snd::Life);
            let p = self.pos(&self.player) - vec2(0.0, 1.0);
            self.texts.push(FText { p, s: "VIE +1".into(), life: 1.6, color: MINT });
        }
        if self.score > self.record {
            self.record = self.score;
            self.new_record = true;
        }
    }

    fn burst(&mut self, p: Vec2, color: Color, count: usize, spd: f32, size: f32) {
        for _ in 0..count {
            let a = gen_range(0.0, std::f32::consts::TAU);
            let v = spd * gen_range(0.3, 1.3);
            self.particles.push(Particle {
                p,
                v: vec2(a.cos(), a.sin()) * v,
                life: gen_range(0.5, 1.0),
                color,
                size: size * gen_range(0.5, 1.5),
            });
        }
    }

    /// Le joueur devient invincible : TOUTES les spores sorties deviennent bleues et
    /// vulnérables (même celles sorties du nid ou en récupération entre-temps).
    fn give_power(&mut self, dur: f32) {
        if self.power <= 0.0 {
            self.drone_combo = 0;
        }
        for d in self.drones.iter_mut() {
            if d.st == DState::Out && !d.scared {
                d.scared = true;
                d.calm = 0.0;
                reverse(&mut d.e);
            }
        }
        self.power = self.power.max(dur);
    }

    /* ---------- boucle ---------- */
    pub fn update(&mut self, dt: f32) {
        self.time += dt;
        if self.paused {
            return;
        }
        self.state_t += dt;
        self.shake = (self.shake - dt).max(0.0);
        for p in self.particles.iter_mut() {
            p.p += p.v * dt;
            p.v *= 0.92;
            p.life -= dt;
        }
        self.particles.retain(|p| p.life > 0.0);
        for t in self.texts.iter_mut() {
            t.p.y -= dt * 1.2;
            t.life -= dt;
        }
        self.texts.retain(|t| t.life > 0.0);

        if self.auto {
            match self.state {
                State::Title => self.new_game(),
                State::GameOver if self.state_t > 2.5 => self.new_game(),
                State::Play | State::Ready => self.autopilot(),
                _ => {}
            }
        }
        match self.state {
            State::Title => {
                let mut h = self.cat.head;
                move_ent(&mut h, 4.0 * dt, |e| self.cat_arrive(e));
                self.cat.head = h;
            }
            State::Ready => {
                if self.state_t > 2.2 {
                    self.set_state(State::Play);
                }
            }
            State::Play => self.update_play(dt),
            State::Dying => {
                if self.state_t > 1.8 {
                    self.lives = self.lives.saturating_sub(1);
                    if self.lives == 0 {
                        self.set_state(State::GameOver);
                        self.save_record();
                    } else {
                        self.reset_positions();
                        self.set_state(State::Ready);
                    }
                }
            }
            State::Clear => {
                if self.state_t > 2.8 {
                    self.level += 1;
                    self.start_level();
                }
            }
            State::GameOver => {}
        }
    }

    fn update_play(&mut self, dt: f32) {
        // invincibilité (en pause pendant le grignotage)
        if self.power > 0.0 && self.munch <= 0.0 {
            self.power -= dt;
            if self.power < 1.2 {
                self.tick_t -= dt;
                if self.tick_t <= 0.0 {
                    self.sounds.push(Snd::Tick);
                    self.tick_t = 0.2;
                }
            }
            if self.power <= 0.0 {
                self.power = 0.0;
                self.combo = 0;
                self.drone_combo = 0;
                for d in self.drones.iter_mut() {
                    if d.scared {
                        d.calm = DRONE_CALM;
                    }
                    d.scared = false;
                }
            }
        }

        // joueur (demi-tour immédiat possible), immobile pendant qu'il grignote
        if self.munch > 0.0 {
            self.munch -= dt;
            if self.munch <= 0.0 {
                self.munch = 0.0;
                self.digest = DIGEST;
                self.resume_after_munch();
            }
            if gen_range(0.0, 1.0) < dt * 14.0 {
                let p = self.pos(&self.player) + vec2(self.player.fx as f32, self.player.fy as f32) * 0.3;
                let c = self.munch_col;
                self.burst(p, c, 1, 2.0, 0.07);
            }
        } else {
            self.digest = (self.digest - dt).max(0.0);
            if let Some(w) = self.want {
                if self.player.moving() && w.0 == -self.player.dx && w.1 == -self.player.dy {
                    reverse(&mut self.player);
                }
            }
            let mut p = self.player;
            move_ent(&mut p, self.player_speed() * dt, |e| self.player_arrive(e));
            self.player = p;
            if self.player.fx != 0 {
                self.face_x = self.player.fx;
            }
        }
        let pt = self.player_tile();
        let key = pt.1 * self.maze.w + pt.0;
        if key != self.bfs_key {
            self.bfs_key = key;
            self.compute_bfs(pt.0, pt.1);
        }

        // chenille
        if self.cat.stun > 0.0 {
            self.cat.stun -= dt;
        } else {
            let sp = self.head_speed() * if self.power > 0.0 { 0.6 } else { 1.0 } * dt;
            let mut h = self.cat.head;
            move_ent(&mut h, sp, |e| self.cat_arrive(e));
            self.cat.head = h;
        }

        // spores
        for i in 0..self.drones.len() {
            match self.drones[i].st {
                DState::Home | DState::Dead => {
                    self.drones[i].wait -= dt;
                    if self.drones[i].wait <= 0.0 {
                        if self.drones[i].st == DState::Dead {
                            self.drones[i].st = DState::Home;
                            self.drones[i].wait = 2.5;
                        } else {
                            let at = Ent::at(self.maze.d);
                            let kind = self.drones[i].kind;
                            let d = &mut self.drones[i];
                            d.st = DState::Out;
                            d.e = at;
                            // pendant l'invincibilité, une spore sort du nid déjà vulnérable
                            d.scared = self.power > 0.0;
                            d.calm = 0.0;
                            let p = self.pos(&at);
                            self.burst(p, DRONE_COLORS[kind], 10, 3.0, 0.12);
                        }
                    }
                }
                DState::Out => {
                    self.drones[i].calm = (self.drones[i].calm - dt).max(0.0);
                    let (kind, scared) = (self.drones[i].kind, self.drones[i].scared);
                    let sp = if scared { 2.5 } else { self.drone_speed() } * dt;
                    let mut e = self.drones[i].e;
                    move_ent(&mut e, sp, |e| self.drone_arrive(kind, scared, e));
                    self.drones[i].e = e;
                }
            }
        }

        // arbres qui poussent
        for t in self.trees.iter_mut() {
            t.age += dt;
        }
        self.tree_t -= dt;
        let max_trees = (3 + self.level as usize / 2).min(6);
        if self.tree_t <= 0.0 {
            self.tree_t = gen_range(5.0, 9.0);
            if self.trees.len() < max_trees {
                let hp = self.cat.head;
                let cands: Vec<(i32, i32)> = self
                    .maze
                    .floor_tiles()
                    .into_iter()
                    .filter(|&(x, y)| {
                        self.bfs_at(x, y) >= 5.0
                            && self.bfs_at(x, y) < 999.0
                            && self.wdist(x, y, hp.x, hp.y) > 9.0
                            && (x, y) != self.maze.d
                            && !self.trees.iter().any(|t| (t.x, t.y) == (x, y))
                    })
                    .collect();
                if !cands.is_empty() {
                    let (x, y) = rnd(&cands);
                    self.trees.push(Tree { x, y, age: 0.0 });
                }
            }
        }

        self.collisions();

        if self.state == State::Play && self.cat.n() == 0 && self.loose.is_empty() {
            self.set_state(State::Clear);
            self.cat.dead = true;
            let hp = self.pos(&self.cat.head);
            self.burst(hp, Color::new(1.0, 0.18, 0.43, 1.0), 50, 7.0, 0.18);
            let bonus = 1000 * self.level;
            let mid = vec2(self.maze.w as f32 / 2.0 - 0.5, self.maze.h as f32 / 2.0 + 1.5);
            self.add_score(bonus, Some(mid), NEON_GOLD, format!("+{bonus}"));
            self.sounds.push(Snd::Clear);
            self.shake = 0.4;
            self.save_record();
        }
    }

    fn collisions(&mut self) {
        let pp = self.pos(&self.player);

        if self.munch <= 0.0 {
            self.bite(pp, self.digest > 0.0);
        }
        if self.cat.dead {
            return;
        }
        self.dangers(pp);
    }

    /// Fin du grignotage : le joueur repart (direction demandée, sinon tout droit,
    /// sinon n'importe quel passage libre).
    fn resume_after_munch(&mut self) {
        if self.player.moving() {
            return;
        }
        let e = self.player;
        let mut order: Vec<(i32, i32)> = Vec::new();
        if let Some(w) = self.want {
            order.push(w);
        }
        order.push((e.fx, e.fy));
        order.extend(DIRS);
        if let Some(&d) = order.iter().find(|d| (d.0 != 0 || d.1 != 0) && !self.maze.blocked(e.x, e.y, **d)) {
            set_move(&self.maze, &mut self.player, d);
            self.want = Some(d);
        }
    }

    /* ---------- pilote automatique ---------- */

    /// Distances (en cases) depuis plusieurs sources ; `pass` dit si une case est franchissable.
    fn flood<F: Fn(i32, i32) -> bool>(&self, sources: &[(i32, i32)], pass: F) -> Vec<i32> {
        let (w, h) = (self.maze.w, self.maze.h);
        let mut dist = vec![i32::MAX; (w * h) as usize];
        let mut q = VecDeque::new();
        for &(x, y) in sources {
            let i = (y * w + self.maze.wrap_x(x)) as usize;
            if dist[i] != 0 {
                dist[i] = 0;
                q.push_back((self.maze.wrap_x(x), y));
            }
        }
        while let Some((x, y)) = q.pop_front() {
            let cur = dist[(y * w + x) as usize];
            for d in DIRS {
                if self.maze.blocked(x, y, d) {
                    continue;
                }
                let (nx, ny) = (self.maze.wrap_x(x + d.0), y + d.1);
                let ni = (ny * w + nx) as usize;
                if dist[ni] == i32::MAX && pass(nx, ny) {
                    dist[ni] = cur + 1;
                    q.push_back((nx, ny));
                }
            }
        }
        dist
    }

    /// Choisit la direction du joueur : va vers un anneau (côté queue) ou une boule
    /// en évitant la tête et les spores ; s'enfuit s'il n'y a pas de chemin sûr.
    fn autopilot(&mut self) {
        let w = self.maze.w;
        let at = |v: &Vec<i32>, p: (i32, i32)| v[(p.1 * w + p.0) as usize];
        let me = self.player_tile();

        // sources de danger : la tête (sauf invincible / assommée) et les spores non effrayées
        let mut danger: Vec<(i32, i32)> = Vec::new();
        let h = self.cat.head;
        if !self.cat.dead && self.cat.stun <= 0.5 && self.power <= 1.5 {
            danger.push((h.x, h.y));
            danger.push((h.tx, h.ty));
        }
        for d in &self.drones {
            if d.st == DState::Out && !(d.scared && self.power > 2.5) {
                danger.push((d.e.x, d.e.y));
                danger.push((d.e.tx, d.e.ty));
            }
            // spore sur le point de sortir de son nid
            if d.st == DState::Home && d.wait < 1.5 {
                danger.push(self.maze.d);
            }
        }
        let dd = if danger.is_empty() { vec![i32::MAX; (w * self.maze.h) as usize] } else { self.flood(&danger, |_, _| true) };
        const SAFE: i32 = 3;

        // cibles : anneaux attachés (on préfère ceux proches de la queue) et boules libres
        let head_far = self.flood(&[(h.x, h.y)], |_, _| true);
        let mut targets: Vec<((i32, i32), i32)> = Vec::new();
        let n = self.cat.n();
        for i in 1..=n {
            let p = self.seg_pos(i);
            let t = (self.maze.wrap_x(p.x.round() as i32), p.y.round() as i32);
            // sans invincibilité, on évite les anneaux collés à la tête
            if self.power <= 0.0 && at(&head_far, t) < SAFE + 1 {
                continue;
            }
            targets.push((t, -(i as i32)));
        }
        for l in &self.loose {
            targets.push(((self.maze.wrap_x(l.p.x.round() as i32), l.p.y.round() as i32), -20));
        }

        // chemin sûr depuis le joueur (cases trop proches d'un danger interdites)
        let safe = |x: i32, y: i32| dd[(y * w + x) as usize] > SAFE;
        let from_me = self.flood(&[me], |x, y| safe(x, y));
        let best = targets
            .iter()
            // marge en plus autour de la cible : le joueur reste immobile pendant qu'il mâche
            .filter(|(t, _)| at(&from_me, *t) != i32::MAX && at(&dd, *t) > SAFE + 2)
            .min_by_key(|(t, bonus)| at(&from_me, *t) * 4 + bonus);
        let dir = if let Some(&(t, _)) = best {
            // on remonte depuis la cible : la case voisine du joueur la plus proche
            let back = self.flood(&[t], |x, y| safe(x, y) || (x, y) == me);
            DIRS.iter()
                .copied()
                .filter(|&d| !self.maze.blocked(me.0, me.1, d))
                .min_by_key(|&d| at(&back, (self.maze.wrap_x(me.0 + d.0), me.1 + d.1)))
        } else {
            None
        };
        // pas de cible atteignable sans risque : on s'éloigne au maximum des dangers
        let dir = dir
            .filter(|&d| {
                let nb = (self.maze.wrap_x(me.0 + d.0), me.1 + d.1);
                at(&dd, nb) > 1
            })
            .or_else(|| {
                DIRS.iter()
                    .copied()
                    .filter(|&d| !self.maze.blocked(me.0, me.1, d))
                    .max_by_key(|&d| at(&dd, (self.maze.wrap_x(me.0 + d.0), me.1 + d.1)))
            });
        if let Some(d) = dir {
            self.want = Some(d);
        }
    }

    fn start_munch(&mut self, dur: f32, col: Color) {
        self.munch = dur;
        self.munch_max = dur;
        self.munch_col = col;
    }

    /// Le joueur croque au plus une chose : anneau, boule libre ou arbre.
    fn bite(&mut self, pp: Vec2, digesting: bool) {
        // anneaux encore attachés : on croque le plus proche
        let mut best = 0;
        let mut bd = RING_R * RING_R;
        let facing = vec2(self.player.fx as f32, self.player.fy as f32);
        let w = self.maze.w as f32;
        for i in 1..=self.cat.n() {
            let sp = self.seg_pos(i);
            if digesting {
                let mut d = sp - pp;
                if d.x > w / 2.0 {
                    d.x -= w;
                } else if d.x < -w / 2.0 {
                    d.x += w;
                }
                if d.dot(facing) < 0.15 {
                    continue; // pas devant le joueur : on l'ignore pendant la digestion
                }
            }
            let v = self.d2(pp, sp);
            if v < bd {
                bd = v;
                best = i;
            }
        }
        if best > 0 {
            let col = macroquad::color::hsl_to_rgb(seg_hue(best), 1.0, 0.7);
            self.cut_at(best);
            self.start_munch(MUNCH_RING, col);
            return;
        }

        // boules libres
        let mut k = self.loose.len();
        while k > 0 {
            k -= 1;
            if self.d2(pp, self.loose[k].p) < ITEM_R * ITEM_R {
                let l = self.loose.remove(k);
                let c = Color::new(1.0, 0.91, 0.66, 1.0);
                let pts = self.ball_value();
                self.add_score(pts, Some(l.p), c, pts.to_string());
                self.burst(l.p, c, 8, 3.0, 0.12);
                self.sounds.push(Snd::Orb);
                self.give_power(1.6);
                self.start_munch(MUNCH_ORB, c);
                return;
            }
        }

        // arbres croqués par le joueur
        let mut k = self.trees.len();
        while k > 0 {
            k -= 1;
            if self.trees[k].age > Tree::GROW && self.d2(pp, self.trees[k].p()) < ITEM_R * ITEM_R {
                let t = self.trees.remove(k);
                let pts = 100 + 50 * self.level;
                self.add_score(pts, Some(t.p()), MINT, pts.to_string());
                self.burst(t.p(), MINT, 14, 4.0, 0.12);
                self.sounds.push(Snd::Tree);
                self.start_munch(MUNCH_TREE, MINT);
                return;
            }
        }
    }

    /// Tête et spores : contacts dangereux, et la tête qui regrossit.
    fn dangers(&mut self, pp: Vec2) {
        let hp = self.pos(&self.cat.head);

        // la tête récupère boules libres et arbres : la chenille grandit
        if self.cat.stun <= 0.0 {
            let mut grown: Vec<Vec2> = Vec::new();
            let mut k = self.loose.len();
            while k > 0 {
                k -= 1;
                if self.d2(hp, self.loose[k].p) < ABSORB_R * ABSORB_R {
                    let p = self.loose.remove(k).p;
                    // elle récupère une de ses boules : le joueur perd sa valeur
                    let pts = self.ball_value();
                    self.score = self.score.saturating_sub(pts);
                    self.texts.push(FText { p: p - vec2(0.0, 0.6), s: format!("-{pts}"), life: 1.3, color: Color::new(1.0, 0.25, 0.3, 1.0) });
                    grown.push(p);
                }
            }
            let mut k = self.trees.len();
            while k > 0 {
                k -= 1;
                if self.trees[k].age > Tree::GROW && self.d2(hp, self.trees[k].p()) < ABSORB_R * ABSORB_R {
                    grown.push(self.trees.remove(k).p());
                }
            }
            for p in grown {
                let last = *self.cat.hist.back().unwrap();
                self.cat.hist.push_back(last);
                let red = Color::new(1.0, 0.36, 0.54, 1.0);
                self.texts.push(FText { p, s: "+1 ANNEAU".into(), life: 1.0, color: red });
                self.sounds.push(Snd::Regrow);
                self.burst(p, red, 10, 3.0, 0.12);
            }
        }

        // contact avec la tête
        if self.cat.stun <= 0.0 && self.d2(pp, hp) < HEAD_R * HEAD_R {
            if self.power > 0.0 {
                self.cat.stun = 2.5;
                self.add_score(500, Some(hp), Color::new(1.0, 0.62, 0.8, 1.0), "500".into());
                self.sounds.push(Snd::Stun);
                self.shake = 0.3;
                self.burst(hp, NEON_GOLD, 20, 5.0, 0.12);
            } else {
                return self.die();
            }
        }

        // spores
        for i in 0..self.drones.len() {
            if self.drones[i].st != DState::Out {
                continue;
            }
            let dp = self.pos(&self.drones[i].e);
            if self.drones[i].calm <= 0.0 && self.d2(pp, dp) < DRONE_R * DRONE_R {
                if self.drones[i].scared {
                    self.drone_combo += 1;
                    let pts = 200 * 2u32.pow(self.drone_combo.min(4) - 1);
                    self.add_score(pts, Some(dp), Color::new(0.56, 0.7, 1.0, 1.0), pts.to_string());
                    self.sounds.push(Snd::Drone(self.drone_combo - 1));
                    self.burst(dp, Color::new(0.37, 0.53, 1.0, 1.0), 18, 5.0, 0.12);
                    let d = &mut self.drones[i];
                    d.st = DState::Dead;
                    d.wait = 3.0;
                    d.scared = false;
                } else {
                    return self.die();
                }
            }
        }
    }

    fn cut_at(&mut self, i: usize) {
        let pos = self.seg_pos(i);
        let tail: Vec<Vec2> = (i + 1..=self.cat.n()).map(|j| self.seg_pos(j)).collect();
        self.combo = (self.combo + 1).min(10);
        let col = macroquad::color::hsl_to_rgb(seg_hue(i), 1.0, 0.72);
        let pts = self.ball_value();
        self.add_score(pts, Some(pos), col, pts.to_string());
        self.burst(pos, col, 14, 4.0, 0.12);
        self.sounds.push(Snd::Eat(self.combo - 1));
        if !tail.is_empty() {
            for p in tail {
                self.loose.push(Loose { p, born: self.time, ph: gen_range(0.0, 6.0) });
            }
            self.sounds.push(Snd::Cut);
            self.shake = self.shake.max(0.25);
            self.texts.push(FText { p: pos - vec2(0.0, 0.8), s: "COUPÉE !".into(), life: 1.2, color: WHITE });
        }
        self.cat.hist.truncate(i);
        let d = self.power_dur();
        self.give_power(d);
    }

    fn die(&mut self) {
        self.set_state(State::Dying);
        self.sounds.push(Snd::Die);
        self.shake = 0.5;
        let p = self.pos(&self.player);
        self.burst(p, MINT, 30, 6.0, 0.16);
        self.save_record();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Un petit robot joue plusieurs minutes simulées : on vérifie qu'il n'y a
    /// pas de panique et que les mécaniques principales se déclenchent.
    #[test]
    fn bot_plays_without_panic() {
        macroquad::rand::srand(42);
        let mut g = Game::new();
        g.persist = false;
        g.record = 0;
        g.new_game();
        let (mut cuts, mut deaths, mut clears, mut max_level) = (0, 0, 0, 1);
        let dt = 1.0 / 60.0;
        for frame in 0..60 * 60 * 15 {
            if frame % 6 == 0 && g.state == State::Play {
                // vise l'anneau le plus proche, avec un peu de hasard
                let p = g.player_tile();
                let target = (1..=g.cat.n())
                    .map(|i| g.seg_pos(i))
                    .chain(g.loose.iter().map(|l| l.p))
                    .min_by(|a, b| {
                        let pa = vec2(p.0 as f32, p.1 as f32);
                        a.distance(pa).partial_cmp(&b.distance(pa)).unwrap()
                    });
                let free: Vec<(i32, i32)> =
                    DIRS.iter().copied().filter(|d| !g.maze.blocked(p.0, p.1, *d)).collect();
                if let Some(t) = target {
                    let best = *free
                        .iter()
                        .min_by(|a, b| {
                            let da = g.wdist(p.0 + a.0, p.1 + a.1, t.x.round() as i32, t.y.round() as i32);
                            let db = g.wdist(p.0 + b.0, p.1 + b.1, t.x.round() as i32, t.y.round() as i32);
                            da.partial_cmp(&db).unwrap()
                        })
                        .unwrap();
                    g.want = Some(if gen_range(0.0, 1.0) < 0.25 { rnd(&free) } else { best });
                }
            }
            let before = (g.state, g.loose.len(), g.cat.n());
            g.update(dt);
            g.sounds.clear();
            if g.cat.n() < before.2 && g.state != State::Ready {
                cuts += 1;
            }
            if g.state != before.0 {
                match g.state {
                    State::Dying => deaths += 1,
                    State::Clear => clears += 1,
                    State::GameOver => g.new_game(),
                    _ => {}
                }
            }
            max_level = max_level.max(g.level);
            assert!(!g.cat.hist.is_empty());
            assert!(g.player.y >= 0 && g.player.y < g.maze.h);
            assert!(g.player.x >= 0 && g.player.x < g.maze.w, "joueur hors du labyrinthe");
            assert!(g.cat.head.x >= 0 && g.cat.head.x < g.maze.w && g.cat.head.y >= 0 && g.cat.head.y < g.maze.h);
        }
        println!("anneaux mangés: {cuts}, morts: {deaths}, niveaux finis: {clears}, niveau max: {max_level}");
        assert!(cuts > 0, "le robot n'a jamais mangé d'anneau");
        assert!(deaths > 0, "personne n'est jamais mort");
    }

    /// Chaque boule mangée rend toutes les spores sorties vulnérables, même si le
    /// joueur était déjà invincible ; une spore qui sort du nid pendant
    /// l'invincibilité est déjà vulnérable.
    #[test]
    fn every_ball_scares_all_drones() {
        macroquad::rand::srand(9);
        let mut g = Game::new();
        g.persist = false;
        g.first_level = 4; // 3 spores
        g.new_game();
        assert_eq!(g.drones.len(), 3);
        g.state = State::Play;
        for d in g.drones.iter_mut() {
            d.st = DState::Out;
            d.scared = false;
        }
        g.give_power(3.0);
        assert!(g.drones.iter().all(|d| d.scared));
        // une spore revient sans être effrayée (sortie du nid / récupération)
        g.drones[0].scared = false;
        g.drones[1].scared = false;
        g.drones[1].calm = 0.5;
        g.give_power(3.0); // nouvelle boule alors qu'il est déjà invincible
        assert!(g.drones.iter().all(|d| d.scared), "toutes les spores doivent être vulnérables");
        assert!(g.drones.iter().all(|d| d.calm == 0.0));
        // sortie du nid pendant l'invincibilité
        g.drones[2].st = DState::Home;
        g.drones[2].scared = false;
        g.drones[2].wait = 0.0;
        g.update(1.0 / 60.0);
        assert_eq!(g.drones[2].st, DState::Out);
        assert!(g.drones[2].scared, "une spore qui sort pendant l'invincibilité doit être vulnérable");
    }

    /// Le pilote automatique joue des parties complètes : il doit terminer des niveaux.
    #[test]
    fn autopilot_clears_levels() {
        macroquad::rand::srand(11);
        let mut g = Game::new();
        g.persist = false;
        g.auto = true;
        let (mut deaths, mut clears, mut best_level) = (0, 0, 1);
        let (mut last_eat, mut quick) = (-10.0f32, 0);
        let dt = 1.0 / 60.0;
        for _ in 0..60 * 60 * 20 {
            let before = g.state;
            g.update(dt);
            if g.sounds.iter().any(|s| matches!(s, Snd::Orb | Snd::Eat(_))) {
                last_eat = g.time;
            }
            g.sounds.clear();
            if g.state != before {
                match g.state {
                    State::Dying => {
                        deaths += 1;
                        let since = g.time - last_eat;
                        if since < 1.5 {
                            quick += 1;
                        }
                        if since < 1.5 {
                            // qui a tué ? la tête ou une spore
                            let pp = g.pos(&g.player);
                            let by_head = g.d2(pp, g.pos(&g.cat.head)) < HEAD_R * HEAD_R;
                            println!("  mort {since:.2}s après une bouchée, par {}", if by_head { "la tête" } else { "une spore" });
                        }
                    }
                    State::Clear => clears += 1,
                    _ => {}
                }
            }
            best_level = best_level.max(g.level);
        }
        println!("pilote : {clears} niveaux terminés, {deaths} vies perdues (dont {quick} juste après une bouchée), niveau max {best_level}");
        assert!(clears >= 3, "le pilote automatique ne termine pas assez de niveaux");
    }

    /// À un carrefour, la tête ne choisit jamais une case occupée par son corps
    /// quand une autre sortie est libre.
    #[test]
    fn head_avoids_own_body() {
        macroquad::rand::srand(5);
        let mut g = Game::new();
        g.persist = false;
        g.new_game();
        g.state = State::Play;
        // un carrefour à 4 sorties
        let j = g
            .maze
            .floor_tiles()
            .into_iter()
            .find(|&(x, y)| DIRS.iter().all(|d| !g.maze.blocked(x, y, *d)))
            .expect("un carrefour");
        let body = (j.0 + 1, j.1);
        let far = g.maze.p;
        for _ in 0..300 {
            g.cat.hist = [j, body, far, far, far, far].into_iter().collect();
            let mut e = Ent::at(j);
            g.cat_arrive(&mut e);
            assert!(e.moving());
            assert_ne!((e.tx, e.ty), body, "la tête est entrée dans son propre corps");
        }
    }

    /// Une boule vaut la même chose attachée ou libre ; si la tête récupère
    /// une boule libre, sa valeur est retirée au score.
    #[test]
    fn ball_score_and_penalty() {
        macroquad::rand::srand(3);
        let mut g = Game::new();
        g.persist = false;
        g.new_game();
        g.state = State::Play;
        g.drones.clear();
        g.level = 2;
        assert_eq!(g.ball_value(), 2 * BALL_POINTS);
        g.score = 1000;
        g.cat.stun = 0.0;
        let hp = g.pos(&g.cat.head);
        let n = g.cat.n();
        g.loose.push(Loose { p: hp, born: 0.0, ph: 0.0 });
        g.player = Ent::at(g.maze.p); // loin de la tête
        g.collisions();
        assert!(g.loose.is_empty());
        assert_eq!(g.cat.n(), n + 1, "la chenille regrandit");
        assert_eq!(g.score, 1000 - 2 * BALL_POINTS, "la boule récupérée est retirée du score");
        g.score = 50;
        let hp = g.pos(&g.cat.head);
        g.loose.push(Loose { p: hp, born: 0.0, ph: 0.0 });
        g.collisions();
        assert_eq!(g.score, 0, "le score ne descend pas sous zéro");
    }

    /// Après avoir grignoté, le joueur repart même s'il était à l'arrêt,
    /// et ne recroque rien pendant la digestion.
    #[test]
    fn player_resumes_after_munch() {
        macroquad::rand::srand(1);
        let mut g = Game::new();
        g.persist = false;
        g.new_game();
        g.state = State::Play;
        g.drones.clear();
        g.cat.stun = 100.0; // la chenille ne bouge pas
        g.player = Ent::at(g.maze.p);
        g.want = None;
        g.start_munch(0.1, WHITE);
        assert!(!g.player.moving());
        for _ in 0..10 {
            g.update(1.0 / 60.0);
        }
        assert!(g.munch <= 0.0);
        assert!(g.player.moving(), "le joueur doit repartir après avoir grignoté");
        assert!(g.digest > 0.0);
        // pendant la digestion, un anneau sous le joueur n'est pas mangé
        let n = g.cat.n();
        let pt = (g.player.x, g.player.y);
        g.cat.hist[1] = pt;
        g.cat.hist[0] = pt;
        g.update(1.0 / 60.0);
        assert_eq!(g.cat.n(), n);
        assert!(g.munch <= 0.0);
        // ... un anneau à une demi-case DERRIÈRE lui est ignoré, un anneau DEVANT est mangé
        let x = g.player.x;
        let y = g.player.y;
        g.player = Ent::at((x, y));
        g.player.fx = 1;
        g.player.fy = 0;
        let p0 = g.pos(&g.player);
        g.cat.head.t = 0.5;
        g.cat.hist[0] = (x, y);
        g.cat.hist[1] = (x - 1, y); // anneau en x - 0.5 : derrière
        let n = g.cat.n();
        g.bite(p0, true);
        assert_eq!(g.cat.n(), n, "anneau derrière : ignoré pendant la digestion");
        g.cat.hist[1] = (x + 1, y); // anneau en x + 0.5 : devant
        g.bite(p0, true);
        assert!(g.cat.n() < n, "anneau devant : mangé même pendant la digestion");
        g.munch = 0.0;
        g.digest = DIGEST;
        g.player = Ent::at((x, y));
        // ... et une boule libre sous le joueur est mangée tout de suite
        assert!(g.digest > 0.0);
        let pp = g.pos(&g.player);
        g.loose.clear(); // retire les boules créées par la coupe ci-dessus
        g.loose.push(Loose { p: pp, born: 0.0, ph: 0.0 });
        g.update(1.0 / 60.0);
        assert!(g.loose.is_empty(), "une boule libre doit être mangée même pendant la digestion");
        assert!(g.munch > 0.0);
    }
}

