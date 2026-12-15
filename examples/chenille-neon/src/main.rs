//! Chenille Néon — un jeu de labyrinthe inspiré des classiques de l'arcade.

mod game;
mod maze;
mod pad;
mod render;
mod sfx;

use game::{Game, State};
use macroquad::prelude::*;
use pad::B;

fn conf() -> Conf {
    Conf {
        window_title: "Chenille Néon".into(),
        window_width: 1280,
        window_height: 800,
        high_dpi: true,
        sample_count: 4,
        window_resizable: true,
        ..Default::default()
    }
}

const DIR_KEYS: [(KeyCode, (i32, i32)); 10] = [
    (KeyCode::Left, (-1, 0)),
    (KeyCode::A, (-1, 0)),
    (KeyCode::Q, (-1, 0)),
    (KeyCode::Right, (1, 0)),
    (KeyCode::D, (1, 0)),
    (KeyCode::Up, (0, -1)),
    (KeyCode::W, (0, -1)),
    (KeyCode::Z, (0, -1)),
    (KeyCode::Down, (0, 1)),
    (KeyCode::S, (0, 1)),
];

#[macroquad::main(conf)]
async fn main() {
    macroquad::rand::srand(macroquad::miniquad::date::now().to_bits());
    let font = load_ttf_font_from_bytes(include_bytes!("../assets/font.ttf")).expect("police");
    let mut sfx = sfx::Sfx::new().await;
    let mut gfx = render::Gfx::new(font);
    let mut g = Game::new();
    g.cheat = std::env::args().skip(1).any(|a| a == "--cheat" || a == "cheat");
    // --auto : le jeu joue tout seul (pilote automatique)
    g.auto = std::env::args().skip(1).any(|a| a == "--auto" || a == "auto");
    // --niveau N (ou --level N) : commencer directement au niveau N
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--niveau" || a == "--level") {
        if let Some(n) = args.get(i + 1).and_then(|v| v.parse::<u32>().ok()) {
            g.first_level = n.max(1);
        }
    }
    if g.cheat || g.auto || g.first_level > 1 {
        g.persist = false; // un score obtenu en trichant ou par le robot ne remplace pas le vrai record
    }
    let mut fullscreen = false;
    let mut swipe: Option<Vec2> = None;
    let shot_dir = std::env::var("CHENILLE_SHOT").ok();
    let mut frames = 0u32;

    loop {
        // --- clavier ---
        for (k, d) in DIR_KEYS {
            if is_key_pressed(k) {
                g.want = Some(d);
            }
        }
        if is_key_pressed(KeyCode::Enter) || is_key_pressed(KeyCode::KpEnter) || is_key_pressed(KeyCode::Space) {
            g.primary_action();
        }
        if is_key_pressed(KeyCode::P) {
            g.toggle_pause();
        }
        if is_key_pressed(KeyCode::Escape) {
            if g.auto || g.state == State::Title || g.state == State::GameOver {
                g.save_record();
                break;
            }
            g.toggle_pause();
        }
        if is_key_pressed(KeyCode::M) {
            sfx.muted = !sfx.muted;
        }
        if is_key_pressed(KeyCode::F11) {
            fullscreen = !fullscreen;
            set_fullscreen(fullscreen);
        }

        // --- manette : pavé directionnel ou stick pour diriger ---
        pad::update();
        for (b, d) in [(B::Left, (-1, 0)), (B::Right, (1, 0)), (B::Up, (0, -1)), (B::Down, (0, 1))] {
            if pad::pressed(b) {
                g.want = Some(d);
            }
        }
        // Croix : jouer / rejouer / reprendre. Options : pause en jeu, sinon comme Croix.
        let in_menu = g.state == State::Title || g.state == State::GameOver || g.paused;
        if pad::pressed(B::Cross) || (pad::pressed(B::Start) && in_menu) {
            g.primary_action();
        } else if pad::pressed(B::Start) || (pad::pressed(B::Circle) && g.paused) {
            g.toggle_pause();
        }
        if pad::pressed(B::Select) {
            sfx.muted = !sfx.muted;
        }

        // --- tactile : glisser pour diriger, toucher pour démarrer ---
        for t in touches() {
            match t.phase {
                TouchPhase::Started => swipe = Some(t.position),
                TouchPhase::Moved => {
                    if let Some(s) = swipe {
                        let d = t.position - s;
                        if d.length() > 24.0 {
                            g.want = Some(if d.x.abs() > d.y.abs() {
                                (d.x.signum() as i32, 0)
                            } else {
                                (0, d.y.signum() as i32)
                            });
                            swipe = Some(t.position);
                        }
                    }
                }
                _ => swipe = None,
            }
        }
        if is_mouse_button_pressed(MouseButton::Left) && g.state != State::Play {
            g.primary_action();
        }

        let dt = get_frame_time().min(1.0 / 30.0);
        g.update(dt);
        for s in g.sounds.drain(..) {
            sfx.play(s);
        }
        gfx.draw(&g, sfx.muted);

        // mode capture pour le développement : CHENILLE_SHOT=dossier
        if let Some(dir) = &shot_dir {
            frames += 1;
            match frames {
                90 => {
                    get_screen_data().export_png(&format!("{dir}/titre.png"));
                    g.new_game();
                }
                330 => {
                    // CHENILLE_SHOT_DIR=up|down|left|right : direction du joueur pour la capture
                    g.want = Some(match std::env::var("CHENILLE_SHOT_DIR").as_deref() {
                        Ok("up") => (0, -1),
                        Ok("down") => (0, -1), // monte d'abord, demi-tour à 405
                        Ok("left") => (-1, 0),
                        _ => (1, 0),
                    });
                }
                405 if std::env::var("CHENILLE_SHOT_DIR").as_deref() == Ok("down") => g.want = Some((0, 1)),
                420 => get_screen_data().export_png(&format!("{dir}/jeu.png")),
                421 => break,
                _ => {}
            }
        }
        next_frame().await;
    }
}
