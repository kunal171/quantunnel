//! The icon, drawn here so that it needs no file and no icon theme.
//!
//! It is the application's own picture, a tunnel seen from its mouth, with
//! the arches in the colour of the [`Mood`]. A panel asks for whatever size
//! it likes, so several are offered.

use super::Mood;

/// The sizes offered, in pixels: what panels commonly ask for, small to
/// large.
pub const SIZES: [u32; 5] = [16, 22, 24, 32, 48];

/// Samples along each side of a pixel when smoothing edges.
const SAMPLES: u32 = 4;

/// The picture is described on a square of this many units.
const CANVAS: f32 = 128.0;

/// The dark square behind the arches, so that they read on any panel.
const BACKGROUND: [f32; 3] = [18.0, 38.0, 28.0];

/// The lit opening in the middle.
const OPENING: [f32; 3] = [234.0, 247.0, 238.0];

/// A square picture, one `[alpha, red, green, blue]` per pixel, row by row
/// from the top: the form a panel is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pixmap {
    /// The length of a side in pixels.
    pub size: u32,
    /// `size * size * 4` bytes.
    pub argb: Vec<u8>,
}

/// The colour of the arches.
const fn colour(mood: Mood) -> [f32; 3] {
    match mood {
        Mood::Off => [150.0, 158.0, 153.0],
        Mood::Busy => [240.0, 180.0, 60.0],
        Mood::On => [90.0, 200.0, 120.0],
        Mood::Trouble => [235.0, 95.0, 85.0],
    }
}

/// The distance from a point to the nearer of an arch's two legs and its
/// top: two upright lines from `bottom` up to `top`, joined by a half
/// circle of `radius` around the middle of the canvas.
fn arch_distance(x: f32, y: f32, radius: f32, top: f32, bottom: f32) -> f32 {
    let centre = CANVAS / 2.0;
    let leg = |leg_x: f32| {
        let nearest = y.clamp(top, bottom);

        (x - leg_x).hypot(y - nearest)
    };
    let legs = leg(centre - radius).min(leg(centre + radius));

    if y <= top {
        legs.min(((x - centre).hypot(y - top) - radius).abs())
    } else {
        legs
    }
}

/// Lays `colour` over `under` with the given strength.
fn over(under: [f32; 4], colour: [f32; 3], strength: f32) -> [f32; 4] {
    let [alpha, red, green, blue] = under;
    let mix = |below: f32, above: f32| above * strength + below * (1.0 - strength);

    [
        strength + alpha * (1.0 - strength),
        mix(red, colour[0]),
        mix(green, colour[1]),
        mix(blue, colour[2]),
    ]
}

/// The picture at one point of the canvas: `[alpha, red, green, blue]`,
/// alpha from 0 to 1.
fn sample(x: f32, y: f32, arches: [f32; 3]) -> [f32; 4] {
    let centre = CANVAS / 2.0;
    let mut pixel = [0.0; 4];

    // A square with rounded corners, as far as the canvas goes.
    let corner = 28.0;
    let inset_x = (x - centre).abs() - (centre - corner);
    let inset_y = (y - centre).abs() - (centre - corner);

    if inset_x.max(0.0).hypot(inset_y.max(0.0)) <= corner {
        pixel = over(pixel, BACKGROUND, 1.0);
    }

    if arch_distance(x, y, 40.0, 62.0, 104.0) <= 5.0 {
        pixel = over(pixel, arches, 1.0);
    }

    if arch_distance(x, y, 22.0, 64.0, 104.0) <= 4.0 {
        pixel = over(pixel, arches, 0.65);
    }

    let in_opening = if y < 68.0 {
        (x - centre).hypot(y - 68.0) <= 8.0
    } else {
        (x - centre).abs() <= 8.0 && y <= 104.0
    };

    if in_opening {
        pixel = over(pixel, OPENING, 1.0);
    }

    pixel
}

/// Draws the icon for `mood`, clamping each side to 1–512 pixels.
pub fn draw(mood: Mood, size: u32) -> Pixmap {
    let size = size.clamp(1, 512);
    let arches = colour(mood);
    // Sizes are a few dozen pixels, far inside what `f32` holds exactly.
    #[expect(clippy::cast_precision_loss, reason = "small whole numbers")]
    let step = CANVAS / (size * SAMPLES) as f32;
    let mut argb = Vec::with_capacity((size * size * 4) as usize);

    for row in 0..size {
        for column in 0..size {
            let mut sum = [0.0_f32; 4];

            for sub_row in 0..SAMPLES {
                for sub_column in 0..SAMPLES {
                    #[expect(clippy::cast_precision_loss, reason = "small whole numbers")]
                    let (x, y) = (
                        ((column * SAMPLES + sub_column) as f32 + 0.5) * step,
                        ((row * SAMPLES + sub_row) as f32 + 0.5) * step,
                    );
                    let [alpha, red, green, blue] = sample(x, y, arches);

                    // Colour counts only as far as the sample is opaque.
                    sum[0] += alpha;
                    sum[1] += red * alpha;
                    sum[2] += green * alpha;
                    sum[3] += blue * alpha;
                }
            }

            #[expect(clippy::cast_precision_loss, reason = "sixteen")]
            let count = (SAMPLES * SAMPLES) as f32;
            let channel = |total: f32| {
                let value = if sum[0] > 0.0 { total / sum[0] } else { 0.0 };

                // Clamped to a byte's range just before.
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "clamped to 0..=255"
                )]
                let byte = value.round().clamp(0.0, 255.0) as u8;

                byte
            };
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "clamped to 0..=255"
            )]
            let alpha = (sum[0] / count * 255.0).round().clamp(0.0, 255.0) as u8;

            argb.extend([alpha, channel(sum[1]), channel(sum[2]), channel(sum[3])]);
        }
    }

    Pixmap { size, argb }
}

/// The icon for `mood` in every size of [`SIZES`].
pub fn all_sizes(mood: Mood) -> Vec<Pixmap> {
    SIZES.iter().map(|size| draw(mood, *size)).collect()
}

#[cfg(test)]
mod tests {
    use super::{Mood, SIZES, all_sizes, draw};

    fn pixel(size: u32, column: u32, row: u32, mood: Mood) -> [u8; 4] {
        let pixmap = draw(mood, size);
        let at = ((row * size + column) * 4) as usize;

        pixmap.argb[at..at + 4].try_into().unwrap()
    }

    #[test]
    fn every_size_is_a_full_square() {
        let pixmaps = all_sizes(Mood::On);

        assert_eq!(pixmaps.len(), SIZES.len());

        for pixmap in pixmaps {
            assert_eq!(pixmap.argb.len(), (pixmap.size * pixmap.size * 4) as usize);
        }
    }

    #[test]
    fn the_corners_are_clear_and_the_middle_is_not() {
        // The square's corners are rounded away.
        assert_eq!(pixel(32, 0, 0, Mood::On)[0], 0);
        assert_eq!(pixel(32, 31, 31, Mood::On)[0], 0);
        // The lit opening, the same in every mood.
        assert_eq!(pixel(32, 16, 20, Mood::On), [255, 234, 247, 238]);
        assert_eq!(pixel(32, 16, 20, Mood::Trouble), [255, 234, 247, 238]);
        // Background between the arches' feet and the edge.
        assert_eq!(pixel(32, 16, 29, Mood::Off), [255, 18, 38, 28]);
    }

    #[test]
    fn the_arches_take_the_colour_of_the_mood() {
        // The top of the outer arch: column 16, canvas y of about 22.
        let top = |mood| pixel(32, 16, 5, mood);

        assert_eq!(top(Mood::On), [255, 90, 200, 120]);
        assert_eq!(top(Mood::Busy), [255, 240, 180, 60]);
        assert_eq!(top(Mood::Trouble), [255, 235, 95, 85]);
        assert_eq!(top(Mood::Off), [255, 150, 158, 153]);
    }

    #[test]
    fn no_two_moods_look_alike() {
        let moods = [Mood::Off, Mood::Busy, Mood::On, Mood::Trouble];

        for (index, first) in moods.iter().enumerate() {
            for second in &moods[index + 1..] {
                assert_ne!(draw(*first, 22), draw(*second, 22));
            }
        }
    }
}
