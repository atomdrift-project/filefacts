use super::*;

#[test]
fn channel_entropy_uniform_rgb() {
    // 256 unique RGB triples — each channel sees every value once,
    // so per-channel entropy is exactly 8.0 bits.
    let mut pixels = Vec::with_capacity(256 * 3);
    for i in 0..=255u8 {
        pixels.extend_from_slice(&[i, i, i]);
    }
    let [r, g, b, a] = channel_histograms(&pixels, 3).map(|h| histogram_entropy(&h));
    assert!((r - 8.0).abs() < 1e-5);
    assert!((g - 8.0).abs() < 1e-5);
    assert!((b - 8.0).abs() < 1e-5);
    assert_eq!(a, 0.0);
}

#[test]
fn edge_density_constant_image_is_zero() {
    let pixels = vec![128u8; 100 * 100 * 3];
    let d = edge_density(&pixels, 100, 100, 3);
    assert!(
        d < 0.01,
        "constant image should have near-zero edge density, got {d}"
    );
}

#[test]
fn edge_density_small_image_is_zero() {
    let pixels = vec![0u8; 4];
    assert_eq!(edge_density(&pixels, 1, 1, 1), 0.0);
}

fn stats(pixels: &[u8], width: usize, height: usize, channels: usize) -> Metrics {
    let mut metrics = Metrics::new();
    emit(pixels, width, height, channels, &mut metrics);
    metrics
}

/// One picture saved as gray, gray with alpha, RGB and RGBA is one picture:
/// how its samples are laid out must not move any statistic.
#[test]
fn statistics_do_not_depend_on_the_channel_layout() {
    let gray: Vec<u8> = (0..32 * 16u32).map(|n| (n * n / 7) as u8).collect();
    let layouts: [(usize, Vec<u8>); 4] = [
        (1, gray.clone()),
        (2, gray.iter().flat_map(|&v| [v, 255]).collect()),
        (3, gray.iter().flat_map(|&v| [v, v, v]).collect()),
        (4, gray.iter().flat_map(|&v| [v, v, v, 255]).collect()),
    ];
    let expected = stats(&gray, 32, 16, 1);
    assert!(expected.get("image.pixel_entropy").unwrap() > 1.0);
    assert!(expected.get("image.edge_density").unwrap() > 0.0);
    for (channels, pixels) in &layouts {
        let got = stats(pixels, 32, 16, *channels);
        for key in [
            "image.pixel_entropy",
            "image.histogram_flatness",
            "image.red_entropy",
            "image.green_entropy",
            "image.blue_entropy",
            "image.neighbor_difference_entropy",
            "image.edge_density",
            "image.color_count",
        ] {
            let (a, b) = (got.get(key).unwrap(), expected.get(key).unwrap());
            assert!(
                (a - b).abs() < 1e-9,
                "{key} with {channels} channels: {a} != {b}"
            );
        }
    }
}

#[test]
fn flatness_runs_from_one_value_to_a_uniform_spread() {
    let mut single = [0u64; 256];
    single[9] = 500;
    assert!(histogram_flatness(&single).abs() < 1e-12);
    assert!((histogram_flatness(&[3; 256]) - 1.0).abs() < 1e-12);
    // Half the values, evenly: seven bits of entropy, but half a histogram.
    let mut half = [0u64; 256];
    half[..128].fill(4);
    assert!((histogram_flatness(&half) - 127.0 / 255.0).abs() < 1e-12);
    assert_eq!(histogram_flatness(&[0; 256]), 0.0);
}

/// A gradient uses every value, so its entropy is maximal, but each step is
/// the same.
#[test]
fn delta_entropy_separates_smooth_pictures_from_noise() {
    let gradient: Vec<u8> = (0..16).flat_map(|_| 0..=255u8).collect();
    assert!((histogram_entropy(&channel_histograms(&gradient, 1)[0]) - 8.0).abs() < 1e-9);
    assert_eq!(delta_entropy(&gradient, 256, 1), 0.0);
    let mut state = 1u32;
    let noise: Vec<u8> = (0..65536)
        .map(|_| {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (state >> 24) as u8
        })
        .collect();
    assert!(delta_entropy(&noise, 256, 1) > 7.9);
}

/// An edge in any color channel is an edge; one in the alpha channel is not.
#[test]
fn edges_are_seen_in_every_color_channel_and_not_in_alpha() {
    let blue_step = [0, 0, 0, 0, 0, 200];
    assert_eq!(edge_density(&blue_step, 2, 1, 3), 1.0);
    let alpha_step = [5, 5, 5, 0, 5, 5, 5, 255];
    assert_eq!(edge_density(&alpha_step, 2, 1, 4), 0.0);
    // Two columns of two rows: both vertical pairs differ, neither
    // horizontal pair does.
    assert_eq!(edge_density(&[0, 0, 200, 200], 2, 2, 1), 0.5);
}

#[test]
fn colors_are_counted_once_each() {
    let pixels = [1, 2, 3, 3, 2, 1, 1, 2, 3, 1, 2, 4];
    assert_eq!(color_count(&pixels, 3), 3);
}

/// Dimensions that do not describe the buffer measure what is there.
#[test]
fn degenerate_dimensions_are_harmless() {
    for (width, height, channels) in [(0, 0, 0), (0, 5, 3), (usize::MAX, 2, 4), (9, 9, 3)] {
        let metrics = stats(&[1, 2, 3, 4], width, height, channels);
        assert!(metrics.get("image.pixel_entropy").unwrap().is_finite());
        assert_eq!(metrics.get("image.edge_density"), Some(0.0));
    }
}
