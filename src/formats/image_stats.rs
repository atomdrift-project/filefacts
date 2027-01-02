//! Pixel-statistic helpers shared by the JPEG and PNG extractors.
//!
//! Every statistic is taken over the color samples alone: an alpha channel
//! describes coverage, not color, and is measured separately. A grayscale
//! image reads as the color image whose three channels are equal, so the same
//! picture gives the same numbers however it was saved.

use crate::bytes::sat_usize;
use crate::metric;
use crate::output::Metrics;
use crate::scan::entropy::shannon_from_histogram;

/// Decoded bytes above which the pixel pass is skipped, bounding what one
/// image costs in memory and time. It admits a 12-megapixel photograph and a
/// 5K screenshot; structural facts do not depend on it.
pub(super) const MAX_DECODE_BYTES: usize = 64 * 1024 * 1024;

/// Emit the `image.*` statistics of an interleaved buffer of one (gray), two
/// (gray, alpha), three (RGB) or four (RGBA) 8-bit channels.
///
/// - `image.pixel_entropy`: Shannon entropy of every color sample, in bits.
/// - `image.{red,green,blue}_entropy`: the same per channel; all three are the gray
///   channel's in a grayscale image.
/// - `image.histogram_flatness`: how evenly samples spread over the 256
///   values, from 0 for a single value to 1 for a uniform histogram.
/// - `image.neighbor_difference_entropy`: entropy of the difference between
///   each sample and its left neighbor. Pictures are locally smooth, so it stays well below
///   `pixel_entropy`; data stored as pixels has no such structure.
/// - `image.edge_density`: see [`edge_density`].
/// - `image.color_count`: distinct colors.
///
/// Returns the alpha channel's histogram, empty when there is none.
pub(super) fn emit(
    pixels: &[u8],
    width: usize,
    height: usize,
    channels: usize,
    metrics: &mut Metrics,
) -> [u64; 256] {
    let histograms = channel_histograms(pixels, channels);
    let [red, green, blue, alpha] = &histograms;
    let mut all = [0u64; 256];
    for channel in [red, green, blue] {
        for (sum, n) in all.iter_mut().zip(channel) {
            *sum += n;
        }
    }
    metrics.insert(metric!("image.pixel_entropy"), histogram_entropy(&all));
    metrics.insert(
        metric!("image.histogram_flatness"),
        histogram_flatness(&all),
    );
    metrics.insert(metric!("image.red_entropy"), histogram_entropy(red));
    metrics.insert(metric!("image.green_entropy"), histogram_entropy(green));
    metrics.insert(metric!("image.blue_entropy"), histogram_entropy(blue));
    metrics.insert(
        metric!("image.neighbor_difference_entropy"),
        delta_entropy(pixels, width, channels),
    );
    metrics.insert(
        metric!("image.edge_density"),
        edge_density(pixels, width, height, channels),
    );
    metrics.insert(
        metric!("image.color_count"),
        if channels < 3 {
            red.iter().filter(|&&n| n > 0).count() as f64
        } else {
            color_count(pixels, channels) as f64
        },
    );
    *alpha
}

/// Byte histograms of the red, green, blue and alpha channels. Gray fills all
/// three color channels; a channel that is absent stays empty.
fn channel_histograms(pixels: &[u8], channels: usize) -> [[u64; 256]; 4] {
    let mut histograms = [[0u64; 256]; 4];
    let [red, green, blue, alpha] = &mut histograms;
    for pixel in pixels.chunks_exact(channels.max(1)) {
        match *pixel {
            [gray] => tally(red, gray),
            [gray, a] => {
                tally(red, gray);
                tally(alpha, a);
            }
            [r, g, b] => {
                tally(red, r);
                tally(green, g);
                tally(blue, b);
            }
            [r, g, b, a] => {
                tally(red, r);
                tally(green, g);
                tally(blue, b);
                tally(alpha, a);
            }
            _ => {}
        }
    }
    if channels < 3 {
        *green = *red;
        *blue = *red;
    }
    histograms
}

/// Shannon entropy of the samples a histogram counts, in bits.
pub(super) fn histogram_entropy(histogram: &[u64; 256]) -> f64 {
    shannon_from_histogram(histogram, sat_usize(histogram.iter().sum::<u64>()))
}

/// Count one occurrence of `value` in a byte histogram. A `u8` always lands
/// inside the 256 bins.
fn tally(histogram: &mut [u64; 256], value: u8) {
    if let Some(bin) = histogram.get_mut(usize::from(value)) {
        *bin += 1;
    }
}

/// The share of samples a uniform histogram would also hold, scaled so that a
/// single repeated value is 0 and a uniform spread is 1.
fn histogram_flatness(histogram: &[u64; 256]) -> f64 {
    let total: u64 = histogram.iter().sum();
    if total == 0 {
        return 0.0;
    }
    let uniform = 1.0 / 256.0;
    let shared: f64 = histogram
        .iter()
        .map(|&n| (n as f64 / total as f64).min(uniform))
        .sum();
    (shared - uniform) / (1.0 - uniform)
}

/// The color samples of one pixel: the first of a gray pixel, the first three
/// otherwise.
fn color(pixel: &[u8]) -> &[u8] {
    match pixel {
        [rgb @ .., _] if rgb.len() == 3 => rgb,
        [gray, _] => std::slice::from_ref(gray),
        _ => pixel,
    }
}

/// Entropy of each color sample's difference (modulo 256) from the sample to
/// its left. Zero for an image one pixel wide.
fn delta_entropy(pixels: &[u8], width: usize, channels: usize) -> f64 {
    let stride = width.saturating_mul(channels);
    if stride == 0 {
        return 0.0;
    }
    let mut histogram = [0u64; 256];
    for row in pixels.chunks_exact(stride) {
        let right = row.chunks_exact(channels).skip(1);
        for (left, right) in row.chunks_exact(channels).zip(right) {
            for (a, b) in color(left).iter().zip(color(right)) {
                tally(&mut histogram, b.wrapping_sub(*a));
            }
        }
    }
    histogram_entropy(&histogram)
}

/// Distinct colors of an RGB or RGBA buffer, from a bitmap of the 24-bit
/// color space.
fn color_count(pixels: &[u8], channels: usize) -> u64 {
    let mut seen = vec![0u64; 1 << 18];
    let mut count = 0;
    for pixel in pixels.chunks_exact(channels) {
        let [r, g, b, ..] = *pixel else {
            continue;
        };
        let index = usize::from(r) << 16 | usize::from(g) << 8 | usize::from(b);
        if let Some(word) = seen.get_mut(index / 64) {
            let bit = 1u64 << (index % 64);
            count += u64::from(*word & bit == 0);
            *word |= bit;
        }
    }
    count
}

/// Fraction of adjacent-pixel pairs (horizontal and vertical) in which any
/// color channel differs by more than the edge threshold. This is a
/// measurement of local contrast, not a steganography verdict: independent
/// random samples tend to have high edge density, while flat graphics and
/// smooth gradients tend to have low edge density.
#[must_use]
pub(super) fn edge_density(pixels: &[u8], width: usize, height: usize, channels: usize) -> f64 {
    const EDGE_THRESHOLD: u8 = 30;
    let stride = width.saturating_mul(channels);
    if stride == 0 {
        return 0.0;
    }
    let mut edges = 0u64;
    let mut pairs = 0u64;
    let mut tally_pair = |a: &[u8], b: &[u8]| {
        let edge = color(a)
            .iter()
            .zip(color(b))
            .any(|(a, b)| a.abs_diff(*b) > EDGE_THRESHOLD);
        edges += u64::from(edge);
        pairs += 1;
    };
    let mut above: Option<&[u8]> = None;
    for row in pixels.chunks_exact(stride).take(height) {
        let right = row.chunks_exact(channels).skip(1);
        for (left, right) in row.chunks_exact(channels).zip(right) {
            tally_pair(left, right);
        }
        let above_row = above.unwrap_or_default().chunks_exact(channels);
        for (above, below) in above_row.zip(row.chunks_exact(channels)) {
            tally_pair(above, below);
        }
        above = Some(row);
    }
    if pairs == 0 {
        return 0.0;
    }
    edges as f64 / pairs as f64
}

#[cfg(test)]
mod tests;
