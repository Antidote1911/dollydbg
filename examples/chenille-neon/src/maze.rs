//! Labyrinthes dessinés en texte, façon arcade : murs d'une case d'épaisseur
//! (tracés en contour fin) et couloirs d'une case partout, 47 x 27 cases.
//!
//! Chaque plan est écrit case par case : `#` mur, `.` couloir.
//! On n'écrit que la moitié gauche (24 colonnes, la dernière étant la colonne
//! centrale) : elle est recopiée en miroir.
//! `C` nid de la chenille, `D` incubateur des spores, `P` départ du joueur.
//! La ligne ouverte sur les deux bords (au milieu) forme un tunnel.
//! Les tests vérifient : pas de cul-de-sac, tout est relié, pas de murs qui se
//! touchent seulement par un coin, pas de couloir sans embranchement trop long.

/// longueur maximale (en cases) d'un couloir sans aucun embranchement
#[cfg(test)]
pub const MAX_CORRIDOR: usize = 12;

#[cfg(test)]
const D4: [(i32, i32); 4] = [(1, 0), (-1, 0), (0, 1), (0, -1)];

pub struct MazeDef {
    pub name: &'static str,
    pub hue: f32,
    pub half: [&'static str; 27],
}

pub const MAZES: [MazeDef; 3] = [
    MazeDef {
        name: "Le Dédale Bleu",
        hue: 215.0,
        half: [
            "########################",
            "#.........#.........#..C",
            "#.###.###.#.###.###.#.#.",
            "#.......#...........#.#.",
            "#.###.#.#####.#.###.#.#.",
            "#.#...#.....#.#...#.#.#.",
            "#.#.#.#.###.#.###.#.#.#.",
            "#.#.#...#...#.......#...",
            "#.#.#.###.#####.###.###.",
            "#.#.#.....#...#...#...#.",
            "#.#.#####.#.#.###.###.#.",
            "#.........#.#.......#...",
            "#.###.#####.###.###.###.",
            "....#...........#...#..D",
            "###.###########.#.#.#.##",
            "#...#...#.....#.#.#.#...",
            "#.###.#.#.#.#.#.#.#.#.#.",
            "#.....#...#.#.#...#...#.",
            "#.#####.#.#.#.###.#####.",
            "#.#.....#...#...#.......",
            "#.#.###.#.#.#.#.#.#.#.##",
            "#.......#.#...#...#.#...",
            "###.###.#.#.#####.#.###.",
            "#.....#...#.......#...#.",
            "#.###.#####.#####.#.#.#.",
            "#...................#..P",
            "########################",
        ],
    },
    MazeDef {
        name: "Les Jardins Violets",
        hue: 285.0,
        half: [
            "########################",
            "#.............#........C",
            "#.#.###.###.#.#.#.#####.",
            "#.#...#.#...#...#.......",
            "#.###.#.#.#.#######.#.##",
            "#...#.....#.#.......#...",
            "#.#.#######.#.###.#####.",
            "#.#.........#...#.......",
            "#.#.###.#.###.#.###.####",
            "#...#...#.#...#.........",
            "#.#.#.###.#.#.#####.#.##",
            "#.#.........#...#...#...",
            "#.#####.#######.#.#.#.##",
            "....#.......#...#.#....D",
            "#.#.#.#####.#.###.######",
            "#.#.#.........#.........",
            "#.#.#######.#.#.#####.##",
            "#.#.........#.#.........",
            "#.###.#.###.#.#.#.######",
            "#...#.#.........#...#...",
            "#.#.#.###.#####.#.#.#.##",
            "#.#.#.......#.....#.....",
            "#.#.###.###.#.###.#####.",
            "#.#...................#.",
            "#.###.#####.#.###.###.#.",
            "#...........#..........P",
            "########################",
        ],
    },
    MazeDef {
        name: "La Serre Turquoise",
        hue: 168.0,
        half: [
            "########################",
            "#.......#...#.......#..C",
            "#.#.###.#.#.#.#.###.#.##",
            "#.#.#.....#...#...#.....",
            "#.#.#.#.###.###.#.#####.",
            "#.....#.....#...#.#.....",
            "###.#.###.###.###.#.####",
            "#...#...#...............",
            "#.#.###.###.#####.#####.",
            "#.#...........#...#.....",
            "#.#.#.#######.#.#.#.####",
            "#...#.#...#.....#.......",
            "#####.#.#.#.#####.###.##",
            "..#.....#...#...#...#..D",
            "#.#.#.#.###.#.#.#.#.#.##",
            "#...#.#...#...#...#.#...",
            "###.#.###.#####.#.#.###.",
            "#.....#.........#...#...",
            "#.#####.#######.#####.#.",
            "#.#...#.....#.......#.#.",
            "#.#.#.###.#.#.#.###.#.#.",
            "#.#.#.....#...#...#.#.#.",
            "#.#.#.#.#.#######.#.#.#.",
            "#.....#.#.#.........#...",
            "#.###.#.#.#.#.###.#####.",
            "#.......#...#..........P",
            "########################",
        ],
    },
];

pub struct Maze {
    /// dimensions en cases (grille de déplacement)
    pub w: i32,
    pub h: i32,
    /// mêmes dimensions (utilisées par le rendu des murs)
    pub tw: i32,
    pub th: i32,
    tiles: Vec<bool>,
    pub p: (i32, i32),
    pub c: (i32, i32),
    pub d: (i32, i32),
    pub name: &'static str,
    pub hue: f32,
    /// identifiant du plan (sert au cache du rendu)
    pub id: u64,
}

impl Maze {
    /// Charge le plan du niveau `level` (les plans tournent en boucle).
    pub fn load(level: u32) -> Maze {
        let idx = (level.max(1) as usize - 1) % MAZES.len();
        let def = &MAZES[idx];
        let rows: Vec<Vec<char>> = def
            .half
            .iter()
            .map(|half| {
                let l: Vec<char> = half.chars().collect();
                let mut r = l.clone();
                r.extend(l[..l.len() - 1].iter().rev());
                r
            })
            .collect();
        let h = rows.len() as i32;
        let w = rows[0].len() as i32;
        let (mut p, mut c, mut d) = ((0, 0), (0, 0), (0, 0));
        let mut tiles = Vec::with_capacity((w * h) as usize);
        for (y, row) in rows.iter().enumerate() {
            for (x, ch) in row.iter().enumerate() {
                let pos = (x as i32, y as i32);
                match ch {
                    'P' => p = pos,
                    'C' => c = pos,
                    'D' => d = pos,
                    _ => {}
                }
                tiles.push(*ch == '#');
            }
        }
        Maze { w, h, tw: w, th: h, tiles, p, c, d, name: def.name, hue: def.hue, id: idx as u64 }
    }

    pub fn wrap_x(&self, x: i32) -> i32 {
        x.rem_euclid(self.w)
    }

    /// Case de mur ? (hors plan = mur, sans rebouclage)
    pub fn tile(&self, x: i32, y: i32) -> bool {
        x < 0 || y < 0 || x >= self.w || y >= self.h || self.tiles[(y * self.w + x) as usize]
    }

    /// La case voisine de (x, y) dans la direction d est-elle un mur ?
    /// (les tunnels se rebouclent horizontalement)
    pub fn blocked(&self, x: i32, y: i32, d: (i32, i32)) -> bool {
        let ny = y + d.1;
        if ny < 0 || ny >= self.h {
            return true;
        }
        self.tile(self.wrap_x(x + d.0), ny)
    }

    /// Toutes les cases libres.
    pub fn floor_tiles(&self) -> Vec<(i32, i32)> {
        let mut v = Vec::new();
        for y in 0..self.h {
            for x in 0..self.w {
                if !self.tile(x, y) {
                    v.push((x, y));
                }
            }
        }
        v
    }

    #[cfg(test)]
    fn exits(&self, x: i32, y: i32) -> usize {
        D4.iter().filter(|&&d| !self.blocked(x, y, d)).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plus long couloir sans embranchement (cases à 2 sorties qui se suivent).
    fn longest_corridor(m: &Maze) -> usize {
        let mut seen = vec![false; (m.w * m.h) as usize];
        let mut longest = 0;
        for (x, y) in m.floor_tiles() {
            if m.exits(x, y) != 2 || seen[(y * m.w + x) as usize] {
                continue;
            }
            let mut n = 0;
            let mut stack = vec![(x, y)];
            seen[(y * m.w + x) as usize] = true;
            while let Some((cx, cy)) = stack.pop() {
                n += 1;
                for d in D4 {
                    if m.blocked(cx, cy, d) {
                        continue;
                    }
                    let (nx, ny) = (m.wrap_x(cx + d.0), cy + d.1);
                    if m.exits(nx, ny) == 2 && !seen[(ny * m.w + nx) as usize] {
                        seen[(ny * m.w + nx) as usize] = true;
                        stack.push((nx, ny));
                    }
                }
            }
            longest = longest.max(n);
        }
        longest
    }

    #[test]
    fn mazes_are_valid() {
        for (i, def) in MAZES.iter().enumerate() {
            for r in def.half.iter() {
                assert_eq!(r.chars().count(), 24, "{}: ligne de mauvaise longueur: {r}", def.name);
            }
            let m = Maze::load(i as u32 + 1);
            assert_eq!((m.w, m.h), (47, 27));
            let floor = m.floor_tiles();
            for &(x, y) in &floor {
                assert!(m.exits(x, y) >= 2, "{}: cul-de-sac en ({x},{y})", m.name);
            }
            let mut seen = vec![false; (m.w * m.h) as usize];
            let mut stack = vec![m.p];
            seen[(m.p.1 * m.w + m.p.0) as usize] = true;
            while let Some((x, y)) = stack.pop() {
                for d in D4 {
                    if m.blocked(x, y, d) {
                        continue;
                    }
                    let (nx, ny) = (m.wrap_x(x + d.0), y + d.1);
                    if !seen[(ny * m.w + nx) as usize] {
                        seen[(ny * m.w + nx) as usize] = true;
                        stack.push((nx, ny));
                    }
                }
            }
            for &(x, y) in &floor {
                assert!(seen[(y * m.w + x) as usize], "{}: case isolée ({x},{y})", m.name);
            }
            for y in 0..m.h - 1 {
                for x in 0..m.w - 1 {
                    let (a, b, c, d) = (m.tile(x, y), m.tile(x + 1, y), m.tile(x, y + 1), m.tile(x + 1, y + 1));
                    assert!(!((a && d && !b && !c) || (b && c && !a && !d)), "{}: murs en diagonale en ({x},{y})", m.name);
                }
            }
            let longest = longest_corridor(&m);
            assert!(longest <= MAX_CORRIDOR, "{}: couloir de {longest} cases", m.name);
            for pos in [m.p, m.c, m.d] {
                assert!(!m.tile(pos.0, pos.1), "{}: marqueur dans un mur", m.name);
            }
            assert!(!m.blocked(0, m.d.1, (-1, 0)), "{}: tunnel fermé", m.name);
        }
    }
}
