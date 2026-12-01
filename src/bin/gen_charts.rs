// Copyright (c) Quentin Kniep
// SPDX-License-Identifier: MIT

//! Generates self-contained SVG charts (and rasterized PNGs) visualizing the
//! W-OTS forgery difficulty and mitigation curves.
//! Run with `cargo run --bin gen_charts --features charts`.
//!
//! The model matches the `winternitz_shield` library: a message digit is
//! uniform in [0, 255], and for reverse chains a signature on digits `s` forges
//! any target `t` with `t_i <= s_i` for all `i`, so the forgeable fraction is
//! `p = prod (s_i + 1) / 256` and the forgery "work" (= log2 of the difficulty
//! `D = 1/p`) is `W = sum log2(256 / (s_i + 1))`. Grinding `N` target hashes
//! succeeds with probability `1 - (1 - 1/D)^N`.
//!
//! The distribution of `W` over messages comes from `analysis::Distribution`,
//! which computes it *exactly* (not sampled) by convolving the 32 i.i.d.
//! per-digit work terms on a fine grid. This resolves the far tails the
//! mitigation chart needs (probabilities down to ~1e-13) and is deterministic.

use std::fmt::Write as _;
use std::fs;

use winternitz_shield::analysis::Distribution;

const OUT_DIR: &str = "charts";
const HASHES_PER_SEC: f64 = 150_000_000.0;
const BEST_OF: f64 = 65536.0; // 2^16 chosen-message candidates

// --- palette (matches banner.svg) ---
const C_BG0: &str = "#070c20";
const C_BG1: &str = "#0b1738";
const C_GRID: &str = "#ffffff";
const C_AXIS: &str = "#33456b";
const C_TITLE: &str = "#eef4ff";
const C_MUTE: &str = "#8ca0c4";
const C_DIM: &str = "#6b80a8";
const C_ACCENT: &str = "#4fe3c9";
const C_PURPLE: &str = "#b07cff";
const C_GREEN: &str = "#19f0a0";
const C_CYAN: &str = "#38bdf8";
const C_PINK: &str = "#ff6b8a";

const FONT: &str = "'Segoe UI',Helvetica,Arial,sans-serif";
const MONO: &str = "'SFMono-Regular',Consolas,'Liberation Mono',monospace";

// --- canvas / plot geometry ---
const W: f64 = 780.0;
const H: f64 = 480.0;
const PLX: f64 = 88.0; // plot left
const PLR: f64 = 748.0; // plot right
const PTY: f64 = 104.0; // plot top
const PBY: f64 = 410.0; // plot bottom
const PLW: f64 = PLR - PLX;
const PLH: f64 = PBY - PTY;

fn main() {
    let dist = Distribution::compute();

    let p10 = dist.quantile(0.10);
    let p50 = dist.quantile(0.50);
    let p90 = dist.quantile(0.90);
    // median work after taking the easiest of 2^16 candidate messages.
    let best_med = dist.quantile(1.0 - 0.5_f64.powf(1.0 / BEST_OF));

    println!("difficulty distribution over known messages (work W = log2 D, bits):");
    println!(
        "  best-of-2^16 median : W = {best_med:.1}  ({})",
        fmt_time(best_med)
    );
    println!("  lucky    (p10)      : W = {p10:.1}  ({})", fmt_time(p10));
    println!("  typical  (p50)      : W = {p50:.1}  ({})", fmt_time(p50));
    println!("  unlucky  (p90)      : W = {p90:.1}  ({})", fmt_time(p90));
    println!("mitigation: messages to grind for a given median security level:");
    for sec in [70.0, 80.0, 90.0] {
        let m = dist.msgs_for_level(sec, 0.5);
        println!(
            "  {sec:.0} bits : {m:.2e} msgs  ({})",
            fmt_secs(m / HASHES_PER_SEC)
        );
    }

    fs::create_dir_all(OUT_DIR).expect("create charts dir");
    write_chart("chart_success", &render_success(best_med, p10, p50, p90));
    write_chart("chart_mitigation", &render_mitigation(&dist));
    println!("wrote {OUT_DIR}/chart_{{success,mitigation}}.{{svg,png}}");
}

/// Writes `<name>.svg` and a 2x rasterized `<name>.png` into `OUT_DIR`.
fn write_chart(name: &str, svg: &str) {
    fs::write(format!("{OUT_DIR}/{name}.svg"), svg).expect("write svg");
    write_png(svg, &format!("{OUT_DIR}/{name}.png"));
}

/// Rasterizes an SVG string to PNG at `PNG_SCALE`x using the pure-Rust resvg
/// stack (no external tools). Text falls back to an installed sans/mono face.
fn write_png(svg: &str, path: &str) {
    use resvg::{tiny_skia, usvg};
    const PNG_SCALE: f32 = 2.0;

    let mut opt = usvg::Options::default();
    // The SVG's font stacks (Segoe UI / SF Mono / Consolas / Liberation Mono)
    // mostly don't resolve on macOS, and fontdb's default generics (Arial /
    // Courier New) aren't installed either — so the legend's `monospace` text
    // lands on a poor last-resort face. Pin the generics to installed fonts.
    let fontdb = opt.fontdb_mut();
    fontdb.load_system_fonts();
    fontdb.set_sans_serif_family("Helvetica");
    fontdb.set_monospace_family("Menlo");
    let tree = usvg::Tree::from_str(svg, &opt).expect("parse svg");
    let size = tree
        .size()
        .to_int_size()
        .scale_by(PNG_SCALE)
        .expect("scale size");
    let mut pixmap = tiny_skia::Pixmap::new(size.width(), size.height()).expect("alloc pixmap");
    resvg::render(
        &tree,
        tiny_skia::Transform::from_scale(PNG_SCALE, PNG_SCALE),
        &mut pixmap.as_mut(),
    );
    pixmap.save_png(path).expect("write png");
}

// ---------------------------------------------------------------------------
// formatting helpers
//
// These mirror `winternitz_shield::estimate` but keep integer precision,
// which reads better as axis-tick labels than the library's 1-decimal form.
// ---------------------------------------------------------------------------

/// Wall-clock estimate for `2^work` hashes at `HASHES_PER_SEC`.
fn fmt_time(work: f64) -> String {
    fmt_secs(2.0_f64.powf(work - HASHES_PER_SEC.log2()))
}

/// Human-readable duration.
fn fmt_secs(secs: f64) -> String {
    const MIN: f64 = 60.0;
    const HR: f64 = 3600.0;
    const DAY: f64 = 86400.0;
    const YR: f64 = DAY * 365.0;
    if secs < 1e-6 {
        format!("{:.0} ns", secs * 1e9)
    } else if secs < 1e-3 {
        format!("{:.0} µs", secs * 1e6)
    } else if secs < 1.0 {
        format!("{:.0} ms", secs * 1e3)
    } else if secs < MIN {
        format!("{:.0} s", secs)
    } else if secs < HR {
        format!("{:.0} min", secs / MIN)
    } else if secs < DAY {
        format!("{:.0} h", secs / HR)
    } else if secs < YR {
        format!("{:.0} d", secs / DAY)
    } else {
        let y = secs / YR;
        if y < 1000.0 {
            format!("{y:.0} y")
        } else {
            let exp = y.log10().floor();
            format!("{:.0}e{:.0} y", y / 10.0_f64.powf(exp), exp)
        }
    }
}

fn f(x: f64) -> String {
    // compact fixed-point for SVG coordinates
    let s = format!("{x:.2}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Shared <defs> + background + outer frame.
fn frame(title: &str, subtitle: &str) -> String {
    let mut s = String::new();
    write!(
        s,
        r##"<svg width="{W}" height="{H}" viewBox="0 0 {W} {H}" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="{title}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0.4" y2="1">
      <stop offset="0" stop-color="{C_BG0}"/>
      <stop offset="1" stop-color="{C_BG1}"/>
    </linearGradient>
    <filter id="glow" x="-30%" y="-30%" width="160%" height="160%">
      <feGaussianBlur stdDeviation="2.2" result="b"/>
      <feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge>
    </filter>
  </defs>
  <rect x="0" y="0" width="{W}" height="{H}" rx="20" fill="url(#bg)"/>
  <rect x="1" y="1" width="{w1}" height="{h1}" rx="19" fill="none" stroke="#ffffff" stroke-opacity="0.06"/>
  <text x="{PLX}" y="42" font-family="{FONT}" font-size="22" font-weight="800" fill="{C_TITLE}">{title}</text>
  <text x="{PLX}" y="64" font-family="{FONT}" font-size="13.5" font-weight="400" fill="{C_MUTE}">{subtitle}</text>
"##,
        w1 = W - 2.0,
        h1 = H - 2.0,
    )
    .unwrap();
    s
}

const LEGEND_DY: f64 = 22.0; // vertical spacing between legend rows

fn legend_row(s: &mut String, x: f64, y: f64, color: &str, label: &str) {
    write!(
        s,
        r#"  <line x1="{}" y1="{}" x2="{}" y2="{}" stroke="{color}" stroke-width="3" stroke-linecap="round"/>
  <text x="{}" y="{}" font-family="{MONO}" font-size="12.5" fill="{C_TITLE}">{label}</text>
"#,
        f(x),
        f(y),
        f(x + 26.0),
        f(y),
        f(x + 36.0),
        f(y + 4.3),
    )
    .unwrap();
}

/// Interior vertical gridline with a bottom axis label and a secondary top label.
fn xtick(s: &mut String, x: f64, bottom: &str, top: &str) {
    write!(
        s,
        r#"  <line x1="{x0}" y1="{PTY}" x2="{x0}" y2="{PBY}" stroke="{C_GRID}" stroke-opacity="0.06"/>
  <text x="{x0}" y="{yb}" font-family="{MONO}" font-size="11.5" fill="{C_MUTE}" text-anchor="middle">{bottom}</text>
  <text x="{x0}" y="{yt}" font-family="{MONO}" font-size="11" fill="{C_DIM}" text-anchor="middle">{top}</text>
"#,
        x0 = f(x),
        yb = f(PBY + 20.0),
        yt = f(PTY - 12.0),
    )
    .unwrap();
}

/// Interior horizontal gridline with a left axis label.
fn ytick(s: &mut String, y: f64, label: &str) {
    write!(
        s,
        r#"  <line x1="{PLX}" y1="{y0}" x2="{PLR}" y2="{y0}" stroke="{C_GRID}" stroke-opacity="0.06"/>
  <text x="{xl}" y="{yt}" font-family="{MONO}" font-size="11.5" fill="{C_MUTE}" text-anchor="end">{label}</text>
"#,
        y0 = f(y),
        xl = f(PLX - 10.0),
        yt = f(y + 4.0),
    )
    .unwrap();
}

/// A data curve with the standard stroke weight and glow.
fn glow_polyline(s: &mut String, points: &str, color: &str) {
    writeln!(
        s,
        r#"  <polyline points="{points}" fill="none" stroke="{color}" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" filter="url(#glow)"/>"#,
    )
    .unwrap();
}

/// A small filled marker dot outlined against the background.
fn dot(s: &mut String, x: f64, y: f64, color: &str) {
    writeln!(
        s,
        r#"  <circle cx="{x0}" cy="{y0}" r="3.2" fill="{color}" stroke="{C_BG1}" stroke-width="1.2"/>"#,
        x0 = f(x),
        y0 = f(y),
    )
    .unwrap();
}

/// Centered bottom x-axis title, rotated left y-axis title, and the closing tag.
fn axis_titles(s: &mut String, xlabel: &str, ylabel: &str) {
    write!(
        s,
        r#"  <text x="{xc}" y="{yb}" font-family="{FONT}" font-size="13" fill="{C_MUTE}" text-anchor="middle">{xlabel}</text>
  <text transform="translate({yx},{yc}) rotate(-90)" font-family="{FONT}" font-size="13" fill="{C_MUTE}" text-anchor="middle">{ylabel}</text>
</svg>
"#,
        xc = f((PLX + PLR) / 2.0),
        yb = f(H - 14.0),
        yx = f(26.0),
        yc = f((PTY + PBY) / 2.0),
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// chart 1: success probability vs. effort
// ---------------------------------------------------------------------------

fn render_success(best: f64, p10: f64, p50: f64, p90: f64) -> String {
    const XL: f64 = 10.0; // log2(N) axis bounds
    const XR: f64 = 62.0;
    let px = |log2n: f64| PLX + (log2n - XL) / (XR - XL) * PLW;
    let py = |p: f64| PTY + (1.0 - p) * PLH;

    let mut s = frame(
        "Forgery success vs. effort",
        "P(forge a valid message) after N hashes, for known messages of different difficulty W = log\u{2082} D",
    );

    for k in (16..=56).step_by(8) {
        xtick(&mut s, px(k as f64), &format!("2^{k}"), &fmt_time(k as f64));
    }
    for i in 0..=4 {
        let p = i as f64 / 4.0;
        ytick(&mut s, py(p), &format!("{}%", (p * 100.0) as i32));
    }

    // 63% knee reference line (N = difficulty D)
    let yk = py(1.0 - (-1.0_f64).exp());
    write!(
        s,
        r#"  <line x1="{PLX}" y1="{yk0}" x2="{PLR}" y2="{yk0}" stroke="{C_ACCENT}" stroke-opacity="0.4" stroke-width="1.2" stroke-dasharray="5 5"/>
  <text x="{xt}" y="{yt}" font-family="{FONT}" font-size="11" fill="{C_ACCENT}" text-anchor="end">N = D · P = 1 − 1/e ≈ 63%</text>
"#,
        yk0 = f(yk),
        xt = f(PLR - 4.0),
        yt = f(yk - 6.0),
    )
    .unwrap();

    axis_box(&mut s);

    let curves = [
        (best, C_PURPLE),
        (p10, C_GREEN),
        (p50, C_CYAN),
        (p90, C_PINK),
    ];
    for (work, color) in curves {
        let mut pts = String::new();
        let steps = 280;
        for i in 0..=steps {
            let log2n = XL + (XR - XL) * i as f64 / steps as f64;
            let prob = 1.0 - (-(2.0_f64.powf(log2n - work))).exp();
            write!(pts, "{},{} ", f(px(log2n)), f(py(prob))).unwrap();
        }
        glow_polyline(&mut s, &pts, color);
        if (XL..=XR).contains(&work) {
            dot(&mut s, px(work), yk, color);
        }
    }

    // legend in the empty low-N region (top-left); aligned columns (mono font)
    let lx = PLX + 18.0;
    let mut ly = PTY + LEGEND_DY;
    for (color, w, name, qual) in [
        (C_PURPLE, best, "chosen msg", "best of 2^16"),
        (C_GREEN, p10, "lucky", "p10"),
        (C_CYAN, p50, "typical", "p50"),
        (C_PINK, p90, "unlucky", "p90"),
    ] {
        let label = format!("W\u{2248}{w:>2.0}   {name:<10} ({qual})");
        legend_row(&mut s, lx, ly, color, &label);
        ly += LEGEND_DY;
    }

    axis_titles(
        &mut s,
        "attacker effort: hashes computed N  (top: wall-clock at 150 MH/s)",
        "forgery success probability",
    );
    s
}

fn axis_box(s: &mut String) {
    write!(
        s,
        r#"  <line x1="{PLX}" y1="{PBY}" x2="{PLR}" y2="{PBY}" stroke="{C_AXIS}" stroke-width="1.4"/>
  <line x1="{PLX}" y1="{PTY}" x2="{PLX}" y2="{PBY}" stroke="{C_AXIS}" stroke-width="1.4"/>
"#,
    )
    .unwrap();
}

// ---------------------------------------------------------------------------
// chart 2: mitigation — security gained by grinding candidate messages
// ---------------------------------------------------------------------------

fn render_mitigation(dist: &Distribution) -> String {
    const XL: f64 = 0.0; // log10(M): M from 1 ...
    const XR: f64 = 13.0; // ... to 10^13 candidate messages
    const YLO: f64 = 35.0; // achieved security level (bits)
    let px = |log10m: f64| PLX + (log10m - XL) / (XR - XL) * PLW;

    // sample the three percentile curves across the M axis first, so the y-axis
    // can be sized to the data (the curve keeps rising ~linearly in log M; it
    // must not be clipped, which is what made an earlier version look flat).
    let steps = 320;
    let mut log_m = Vec::with_capacity(steps + 1);
    let mut w10 = Vec::with_capacity(steps + 1);
    let mut w50 = Vec::with_capacity(steps + 1);
    let mut w90 = Vec::with_capacity(steps + 1);
    for i in 0..=steps {
        let lm = XL + (XR - XL) * i as f64 / steps as f64;
        let m = 10.0_f64.powf(lm);
        log_m.push(lm);
        w10.push(dist.level_for(m, 0.1));
        w50.push(dist.level_for(m, 0.5));
        w90.push(dist.level_for(m, 0.9));
    }
    let ymax = w90.iter().copied().fold(0.0_f64, f64::max);
    let yhi = (ymax / 10.0).ceil() * 10.0; // round the top up to a clean tick
    let py = |w: f64| PTY + (yhi - w) / (yhi - YLO) * PLH;
    let cy = |w: f64| py(w.clamp(YLO, yhi));

    let mut s = frame(
        "Mitigation: security gained by grinding",
        "Grind M candidate messages, sign the hardest \u{2014} achieved forgery work W of the best of M",
    );

    for k in (0..=12).step_by(2) {
        let top = fmt_secs(10.0_f64.powi(k) / HASHES_PER_SEC);
        xtick(&mut s, px(k as f64), &format!("10^{k}"), &top);
    }
    for sec in (40..=yhi as i32).step_by(10) {
        ytick(&mut s, py(sec as f64), &format!("{sec}"));
    }

    axis_box(&mut s);

    // 10–90% outcome band (p90 along the top, p10 back along the bottom)
    let mut band = String::new();
    for i in 0..=steps {
        write!(band, "{},{} ", f(px(log_m[i])), f(cy(w90[i]))).unwrap();
    }
    for i in (0..=steps).rev() {
        write!(band, "{},{} ", f(px(log_m[i])), f(cy(w10[i]))).unwrap();
    }
    writeln!(
        s,
        r#"  <polygon points="{band}" fill="{C_CYAN}" fill-opacity="0.13" stroke="none"/>"#,
    )
    .unwrap();

    let mut med = String::new();
    for i in 0..=steps {
        write!(med, "{},{} ", f(px(log_m[i])), f(cy(w50[i]))).unwrap();
    }
    glow_polyline(&mut s, &med, C_CYAN);

    // reference security levels (80-bit default, plus a stronger target)
    for sec in [80.0_f64, 100.0] {
        let y = py(sec);
        write!(
            s,
            r#"  <line x1="{PLX}" y1="{y0}" x2="{PLR}" y2="{y0}" stroke="{C_ACCENT}" stroke-opacity="0.35" stroke-width="1.2" stroke-dasharray="5 5"/>
  <text x="{xt}" y="{yt}" font-family="{FONT}" font-size="11" fill="{C_ACCENT}" text-anchor="end">{sec:.0}-bit</text>
"#,
            y0 = f(y),
            xt = f(PLR - 4.0),
            yt = f(y - 5.0),
        )
        .unwrap();
        // mark where the median curve reaches this level
        if let Some(lm) = cross(&log_m, &w50, sec) {
            let m = 10.0_f64.powf(lm);
            let x = px(lm);
            writeln!(
                s,
                r#"  <line x1="{x0}" y1="{y0}" x2="{x0}" y2="{PBY}" stroke="{C_CYAN}" stroke-opacity="0.45" stroke-width="1.1" stroke-dasharray="3 3"/>"#,
                x0 = f(x),
                y0 = f(y),
            )
            .unwrap();
            dot(&mut s, x, y, C_CYAN);
            writeln!(
                s,
                r#"  <text x="{xt}" y="{yt}" font-family="{MONO}" font-size="11" fill="{C_TITLE}">{m:.0e} msgs · {t}</text>"#,
                xt = f(x + 8.0),
                yt = f(y + 14.0),
                t = fmt_secs(m / HASHES_PER_SEC),
            )
            .unwrap();
        }
    }

    // "no grinding" anchor at M = 1
    dot(&mut s, px(0.0), cy(w50[0]), C_PINK);
    writeln!(
        s,
        r#"  <text x="{xt}" y="{yt}" font-family="{MONO}" font-size="11" fill="{C_PINK}">no grinding: W≈{w:.0}</text>"#,
        xt = f(px(0.0) + 8.0),
        yt = f(cy(w50[0]) + 4.0),
        w = w50[0],
    )
    .unwrap();

    let lx = PLX + 18.0;
    let ly = PTY + LEGEND_DY;
    legend_row(&mut s, lx, ly, C_CYAN, "median security (best of M)");
    let ly = ly + LEGEND_DY;
    write!(
        s,
        r#"  <rect x="{rx}" y="{ry}" width="26" height="11" rx="2" fill="{C_CYAN}" fill-opacity="0.13"/>
  <text x="{tx}" y="{ty}" font-family="{MONO}" font-size="12.5" fill="{C_TITLE}">10–90% outcome range</text>
"#,
        rx = f(lx),
        ry = f(ly - 5.5),
        tx = f(lx + 36.0),
        ty = f(ly + 4.3),
    )
    .unwrap();

    axis_titles(
        &mut s,
        "mitigation effort: candidate messages grinded M  (top: wall-clock at 150 MH/s)",
        "achieved security level  W = log₂ D  [bits]",
    );
    s
}

/// First x where a monotone-increasing `y` series crosses `target` (linear interp).
fn cross(x: &[f64], y: &[f64], target: f64) -> Option<f64> {
    for i in 1..y.len() {
        if y[i - 1] < target && y[i] >= target {
            let t = (target - y[i - 1]) / (y[i] - y[i - 1]);
            return Some(x[i - 1] + t * (x[i] - x[i - 1]));
        }
    }
    None
}
