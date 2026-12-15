//! Manette (PS5, Xbox…) via gilrs : macroquad ne gère que clavier et souris.
//! `update()` est appelé une fois par image ; ensuite `pressed` s'utilise comme `is_key_pressed`.

use gilrs::{Axis, Button, Gilrs};
use std::cell::RefCell;

#[derive(Clone, Copy)]
pub enum B {
    Left,
    Right,
    Up,
    Down,
    /// Croix (bas).
    Cross,
    /// Rond (droite).
    Circle,
    /// Carré (gauche).
    Square,
    /// Triangle (haut).
    Triangle,
    L1,
    R1,
    L2,
    R2,
    /// Options.
    Start,
    /// Create.
    Select,
}

/// Famille de manette, pour nommer les boutons dans les textes d'aide.
#[derive(Clone, Copy, PartialEq)]
pub enum Kind {
    PlayStation,
    Xbox,
    Nintendo,
}

const N: usize = 14;
/// Seuil du stick gauche pour compter comme une direction.
const DEAD: f32 = 0.5;

struct Pad {
    gilrs: Option<Gilrs>,
    cur: [bool; N],
    prev: [bool; N],
    /// Manette branchée (la première trouvée), `None` sans manette.
    kind: Option<Kind>,
}

thread_local! {
    static PAD: RefCell<Pad> = RefCell::new(Pad {
        gilrs: Gilrs::new().ok(),
        cur: [false; N],
        prev: [false; N],
        kind: None,
    });
}

pub fn update() {
    PAD.with(|p| {
        let p = &mut *p.borrow_mut();
        p.prev = p.cur;
        p.cur = [false; N];
        p.kind = None;
        let Some(g) = &mut p.gilrs else { return };
        while g.next_event().is_some() {}
        for (_, gp) in g.gamepads() {
            p.kind.get_or_insert_with(|| kind_of(gp.vendor_id(), gp.name()));
            let btn = |b| gp.is_pressed(b);
            let (sx, sy) = (gp.value(Axis::LeftStickX), gp.value(Axis::LeftStickY));
            let (hx, hy) = (gp.value(Axis::DPadX), gp.value(Axis::DPadY));
            let c = &mut p.cur;
            c[B::Left as usize] |= btn(Button::DPadLeft) || sx < -DEAD || hx < -DEAD;
            c[B::Right as usize] |= btn(Button::DPadRight) || sx > DEAD || hx > DEAD;
            c[B::Up as usize] |= btn(Button::DPadUp) || sy > DEAD || hy > DEAD;
            c[B::Down as usize] |= btn(Button::DPadDown) || sy < -DEAD || hy < -DEAD;
            c[B::Cross as usize] |= btn(Button::South);
            c[B::Circle as usize] |= btn(Button::East);
            c[B::Square as usize] |= btn(Button::West);
            c[B::Triangle as usize] |= btn(Button::North);
            c[B::L1 as usize] |= btn(Button::LeftTrigger);
            c[B::R1 as usize] |= btn(Button::RightTrigger);
            c[B::L2 as usize] |= btn(Button::LeftTrigger2);
            c[B::R2 as usize] |= btn(Button::RightTrigger2);
            c[B::Start as usize] |= btn(Button::Start);
            c[B::Select as usize] |= btn(Button::Select);
        }
    });
}

pub fn pressed(b: B) -> bool {
    PAD.with(|p| {
        let p = p.borrow();
        p.cur[b as usize] && !p.prev[b as usize]
    })
}

/// Reconnaît la famille d'après le fabricant USB, sinon d'après le nom.
/// Les manettes inconnues prennent les noms Xbox, le standard le plus répandu.
fn kind_of(vendor: Option<u16>, name: &str) -> Kind {
    let n = name.to_lowercase();
    match vendor {
        Some(0x054c) => Kind::PlayStation,
        Some(0x057e) => Kind::Nintendo,
        _ if ["ps3", "ps4", "ps5", "playstation", "dualshock", "dualsense", "sony"].iter().any(|k| n.contains(k)) => {
            Kind::PlayStation
        }
        _ if ["nintendo", "switch", "joy-con", "pro controller"].iter().any(|k| n.contains(k)) => Kind::Nintendo,
        _ => Kind::Xbox,
    }
}

pub fn kind() -> Option<Kind> {
    PAD.with(|p| p.borrow().kind)
}

/// Nom du bouton tel qu'il est écrit sur la manette branchée.
pub fn name(b: B) -> &'static str {
    let k = kind().unwrap_or(Kind::Xbox);
    let names: [&str; 8] = match k {
        //                  Cross   Circle  Square   Triangle    L1    R1    R2    Start
        Kind::PlayStation => ["Croix", "Rond", "Carré", "Triangle", "L1", "R1", "R2", "Options"],
        Kind::Xbox => ["A", "B", "X", "Y", "LB", "RB", "RT", "Menu"],
        Kind::Nintendo => ["B", "A", "Y", "X", "L", "R", "ZR", "+"],
    };
    match b {
        B::Cross => names[0],
        B::Circle => names[1],
        B::Square => names[2],
        B::Triangle => names[3],
        B::L1 => names[4],
        B::R1 => names[5],
        B::R2 => names[6],
        B::Start => names[7],
        _ => "",
    }
}
