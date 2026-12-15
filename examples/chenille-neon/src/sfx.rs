//! Effets sonores synthétisés au démarrage (aucun fichier audio externe).

use macroquad::audio::{load_sound_from_bytes, play_sound, PlaySoundParams, Sound};

#[derive(Clone, Copy, Debug)]
pub enum Snd {
    Eat(u32),
    Orb,
    Cut,
    Drone(u32),
    Stun,
    Die,
    Clear,
    Life,
    Regrow,
    Tree,
    Tick,
    Start,
}

#[derive(Clone, Copy)]
enum Wave {
    Sq,
    Saw,
    Tri,
    Noise,
}

struct N {
    f: f32,
    dur: f32,
    w: Wave,
    vol: f32,
    slide: f32,
    delay: f32,
}

const fn n(f: f32, dur: f32, w: Wave, vol: f32, slide: f32, delay: f32) -> N {
    N { f, dur, w, vol, slide, delay }
}

const SR: u32 = 44100;

fn synth(notes: &[N]) -> Vec<u8> {
    let total = notes.iter().map(|n| n.delay + n.dur).fold(0.0f32, f32::max) + 0.02;
    let len = (total * SR as f32) as usize;
    let mut buf = vec![0f32; len];
    let mut seed: u32 = 0x9E37_79B9;
    for note in notes {
        let start = (note.delay * SR as f32) as usize;
        let cnt = (note.dur * SR as f32) as usize;
        let mut ph = 0f32;
        let mut lp = 0f32;
        for i in 0..cnt {
            let k = i as f32 / cnt as f32;
            let f = note.f * note.slide.powf(k);
            ph = (ph + f / SR as f32).fract();
            let v = match note.w {
                Wave::Sq => {
                    if ph < 0.5 {
                        1.0
                    } else {
                        -1.0
                    }
                }
                Wave::Saw => 2.0 * ph - 1.0,
                Wave::Tri => 4.0 * (ph - 0.5).abs() - 1.0,
                Wave::Noise => {
                    seed ^= seed << 13;
                    seed ^= seed >> 17;
                    seed ^= seed << 5;
                    let r = (seed as f32 / u32::MAX as f32) * 2.0 - 1.0;
                    lp += (r - lp) * 0.3;
                    lp * 2.0
                }
            };
            let attack = (i as f32 / (0.004 * SR as f32)).min(1.0);
            let env = (1.0 - k).powi(2) * attack;
            if start + i < len {
                buf[start + i] += v * env * note.vol;
            }
        }
    }
    wav(&buf)
}

fn wav(s: &[f32]) -> Vec<u8> {
    let data_len = (s.len() * 2) as u32;
    let mut v = Vec::with_capacity(44 + s.len() * 2);
    v.extend(b"RIFF");
    v.extend((36 + data_len).to_le_bytes());
    v.extend(b"WAVEfmt ");
    v.extend(16u32.to_le_bytes());
    v.extend(1u16.to_le_bytes());
    v.extend(1u16.to_le_bytes());
    v.extend(SR.to_le_bytes());
    v.extend((SR * 2).to_le_bytes());
    v.extend(2u16.to_le_bytes());
    v.extend(16u16.to_le_bytes());
    v.extend(b"data");
    v.extend(data_len.to_le_bytes());
    for x in s {
        v.extend(((x.clamp(-1.0, 1.0) * 32767.0) as i16).to_le_bytes());
    }
    v
}

async fn load(notes: &[N]) -> Option<Sound> {
    load_sound_from_bytes(&synth(notes)).await.ok()
}

pub struct Sfx {
    eat: Vec<Option<Sound>>,
    drone: Vec<Option<Sound>>,
    orb: Option<Sound>,
    cut: Option<Sound>,
    stun: Option<Sound>,
    die: Option<Sound>,
    clear: Option<Sound>,
    life: Option<Sound>,
    regrow: Option<Sound>,
    tree: Option<Sound>,
    tick: Option<Sound>,
    start: Option<Sound>,
    pub muted: bool,
}

impl Sfx {
    pub async fn new() -> Sfx {
        use Wave::*;
        let mut eat = Vec::new();
        for c in 0..12 {
            let f = 392.0 * 1.1225f32.powi(c);
            eat.push(load(&[n(f, 0.13, Sq, 0.18, 1.6, 0.0), n(f * 2.0, 0.08, Tri, 0.12, 1.3, 0.03)]).await);
        }
        let mut drone = Vec::new();
        for c in 0..4 {
            let f = 260.0 * (1.0 + c as f32 * 0.25);
            drone.push(load(&[n(f, 0.35, Sq, 0.16, 4.0, 0.0)]).await);
        }
        Sfx {
            eat,
            drone,
            orb: load(&[n(880.0, 0.08, Tri, 0.3, 1.4, 0.0)]).await,
            cut: load(&[n(0.0, 0.3, Noise, 0.45, 1.0, 0.0), n(220.0, 0.3, Saw, 0.16, 0.4, 0.0)]).await,
            stun: load(&[n(140.0, 0.5, Saw, 0.25, 0.5, 0.0), n(0.0, 0.2, Noise, 0.35, 1.0, 0.0)]).await,
            die: load(&[n(700.0, 1.3, Saw, 0.25, 0.08, 0.0), n(350.0, 1.3, Sq, 0.1, 0.1, 0.0)]).await,
            clear: load(&[523.0, 659.0, 784.0, 1047.0, 1319.0]
                .iter()
                .enumerate()
                .map(|(i, &f)| n(f, 0.2, Sq, 0.15, 1.0, i as f32 * 0.09))
                .collect::<Vec<_>>())
            .await,
            life: load(&[660.0, 880.0, 1100.0, 1320.0]
                .iter()
                .enumerate()
                .map(|(i, &f)| n(f, 0.12, Tri, 0.3, 1.0, i as f32 * 0.07))
                .collect::<Vec<_>>())
            .await,
            regrow: load(&[n(110.0, 0.22, Saw, 0.25, 2.2, 0.0)]).await,
            tree: load(&[988.0, 1319.0, 1568.0]
                .iter()
                .enumerate()
                .map(|(i, &f)| n(f, 0.1, Tri, 0.28, 1.0, i as f32 * 0.05))
                .collect::<Vec<_>>())
            .await,
            tick: load(&[n(1500.0, 0.03, Sq, 0.07, 1.0, 0.0)]).await,
            start: load(&[262.0, 330.0, 392.0, 523.0]
                .iter()
                .enumerate()
                .map(|(i, &f)| n(f, 0.14, Sq, 0.13, 1.0, i as f32 * 0.12))
                .collect::<Vec<_>>())
            .await,
            muted: false,
        }
    }

    pub fn play(&self, s: Snd) {
        if self.muted {
            return;
        }
        let snd = match s {
            Snd::Eat(c) => &self.eat[(c as usize).min(self.eat.len() - 1)],
            Snd::Drone(c) => &self.drone[(c as usize).min(self.drone.len() - 1)],
            Snd::Orb => &self.orb,
            Snd::Cut => &self.cut,
            Snd::Stun => &self.stun,
            Snd::Die => &self.die,
            Snd::Clear => &self.clear,
            Snd::Life => &self.life,
            Snd::Regrow => &self.regrow,
            Snd::Tree => &self.tree,
            Snd::Tick => &self.tick,
            Snd::Start => &self.start,
        };
        if let Some(x) = snd {
            play_sound(x, PlaySoundParams { looped: false, volume: 0.6 });
        }
    }
}
