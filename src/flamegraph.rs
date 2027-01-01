//! `scry flamegraph`: the script that it runs, and the SVG that it draws from
//! the folded stacks printed by the run (see `output::folded`).
//!
//! The drawing is our own design rather than a port of `flamegraph.pl`. The
//! root is at the bottom. Each frame is a box as wide as its share of the
//! samples, with its caller below it and its callees above. Siblings are in
//! name order, so the same profile is always drawn the same way. Each box has
//! a tooltip with its name and count, and clicking it zooms in using a little
//! JavaScript. The boxes and names still show without JavaScript.
//!
//! Every name is traced text and therefore untrusted. Names only go into the
//! SVG as escaped text or escaped attributes, and the JavaScript only sets
//! them through `textContent`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, Write};

/// The most samples per second, which is also the limit of `profile:hz`.
pub const MAX_HZ: u32 = 1000;

/// Returns a script that samples every CPU `hz` times a second and counts the
/// user and kernel stacks of each process. The parts of the key are in an
/// order that makes the folded output go from the process through its own code
/// into the kernel. The idle task, which is process 0, is left out because its
/// stacks would only show idle CPUs.
pub fn script(hz: u32) -> String {
    format!("profile:hz:{hz} /pid != 0/ {{ @[comm, ustack, kstack] = count(); }}\n")
}

/// What a flame graph shows.
#[derive(Debug, PartialEq, Eq)]
pub struct Drawn {
    pub stacks: usize,
    pub samples: u64,
}

// The image's width, the margin on each side, and the height of a box, in
// pixels.
const WIDTH: f64 = 1200.0;
const MARGIN: f64 = 10.0;
const BOX_HEIGHT: f64 = 16.0;
// Room above the boxes for the title, subtitle and the zoom reset.
const HEADER: f64 = 64.0;
// Boxes narrower than this are left out, along with everything above them.
const MIN_BOX_WIDTH: f64 = 0.1;
/// The most frames of a stack that are drawn. The kernel records at most 127
/// for each of its two stacks.
const MAX_FRAMES: usize = 512;
// About how wide a character of the 12px monospace font is.
const CHAR_WIDTH: f64 = 7.3;

#[derive(Default)]
struct Node {
    samples: u64,
    children: BTreeMap<String, Node>,
}

impl Node {
    fn depth(&self) -> usize {
        1 + self.children.values().map(Node::depth).max().unwrap_or(0)
    }
}

/// Draws folded stacks, one `stack count` per line, as an SVG on `out`.
/// `subtitle` says what was sampled. Only the 512 frames nearest
/// the root are drawn. Lines that don't end in a count are skipped. Returns
/// `None`, without writing anything, if there are no samples to draw.
pub fn svg(folded: &str, subtitle: &str, mut out: impl Write) -> io::Result<Option<Drawn>> {
    let mut root = Node::default();
    let mut stacks = 0;
    for line in folded.lines() {
        let Some((stack, count)) = line.rsplit_once(' ') else {
            continue;
        };
        let Ok(count) = count.parse::<u64>() else {
            continue;
        };
        if count == 0 {
            continue;
        }
        stacks += 1;
        root.samples = root.samples.saturating_add(count);
        let mut node = &mut root;
        for frame in stack.split(';').take(MAX_FRAMES) {
            node = node.children.entry(frame.to_string()).or_default();
            node.samples = node.samples.saturating_add(count);
        }
    }
    if root.samples == 0 {
        return Ok(None);
    }
    let samples = root.samples;
    let mut drawing = Drawing {
        total: samples as f64,
        height: HEADER + root.depth() as f64 * BOX_HEIGHT + MARGIN,
        boxes: String::new(),
    };
    drawing.draw("all", &root, 0, 0);
    out.write_all(drawing.finish(subtitle).as_bytes())?;
    Ok(Some(Drawn { stacks, samples }))
}

struct Drawing {
    total: f64,
    height: f64,
    boxes: String,
}

impl Drawing {
    // Draws `node` as a box at `depth` above the bottom, followed by its
    // children above it. `start` is how many samples come before it, from left
    // to right.
    fn draw(&mut self, name: &str, node: &Node, start: u64, depth: usize) {
        let span = WIDTH - 2.0 * MARGIN;
        let width = node.samples as f64 / self.total * span;
        if width < MIN_BOX_WIDTH {
            return;
        }
        let x = MARGIN + start as f64 / self.total * span;
        let y = self.height - MARGIN - (depth + 1) as f64 * BOX_HEIGHT;
        let percent = node.samples as f64 / self.total * 100.0;
        let escaped = xml_escape(name);
        let samples = node.samples;
        let plural = if samples == 1 { "" } else { "s" };
        let _ = writeln!(
            self.boxes,
            r#"<g data-name="{escaped}" data-start="{start}" data-samples="{samples}" data-depth="{depth}"><title>{escaped} ({samples} sample{plural}, {percent:.2}%)</title><rect x="{x:.2}" y="{y:.1}" width="{width:.2}" height="{h:.1}" fill="{fill}"/><text x="{tx:.2}" y="{ty:.1}">{label}</text></g>"#,
            h = BOX_HEIGHT - 1.0,
            fill = color(name),
            tx = x + 3.0,
            ty = y + BOX_HEIGHT - 4.5,
            label = xml_escape(&label(name, width)),
        );
        let mut child_start = start;
        for (child_name, child) in &node.children {
            self.draw(child_name, child, child_start, depth + 1);
            child_start = child_start.saturating_add(child.samples);
        }
    }

    fn finish(self, subtitle: &str) -> String {
        let Drawing {
            total,
            height,
            boxes,
        } = self;
        format!(
            r##"<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" version="1.1" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" data-total="{total}">
<style>
text {{ font-family: monospace; font-size: 12px; fill: #000; }}
#frames g {{ cursor: pointer; }}
#frames g:hover rect {{ stroke: #000; stroke-width: 0.5; }}
#frames g.above {{ opacity: 0.5; }}
#title {{ font-size: 17px; text-anchor: middle; }}
#subtitle {{ fill: #555; text-anchor: middle; }}
#reset {{ cursor: pointer; fill: #06c; display: none; }}
</style>
<rect width="100%" height="100%" fill="#fbfaf5"/>
<text id="title" x="{mid}" y="24">scry flamegraph</text>
<text id="subtitle" x="{mid}" y="44">{subtitle}</text>
<text id="reset" x="{MARGIN}" y="44">Reset zoom</text>
<g id="frames">
{boxes}</g>
<script><![CDATA[
{script}
]]></script>
</svg>
"##,
            mid = WIDTH / 2.0,
            subtitle = xml_escape(subtitle),
            script = zoom_script(),
        )
    }
}

// Clicking a box makes it fill the width, with its callees above it and its
// callers dimmed below. Clicking "Reset zoom" shows everything again. Names
// are only ever set through `textContent`. `zoom_script()` fills in the
// constants of the layout.
const SCRIPT: &str = r##"(function () {
  var MARGIN = @MARGIN, SPAN = @SPAN, MIN = @MIN, CHAR = @CHAR;
  var total = +document.documentElement.getAttribute("data-total");
  var boxes = document.querySelectorAll("#frames g");
  var reset = document.getElementById("reset");
  function label(name, width) {
    var fits = Math.floor((width - 6) / CHAR);
    if (fits < 3) return "";
    return name.length <= fits ? name : name.slice(0, fits - 2) + "..";
  }
  function zoom(start, samples, depth) {
    for (var i = 0; i < boxes.length; i++) {
      var g = boxes[i];
      var s = +g.getAttribute("data-start"), n = +g.getAttribute("data-samples");
      var d = +g.getAttribute("data-depth");
      var below = d < depth;
      var shown = below ? s <= start && s + n >= start + samples
                        : s >= start && s + n <= start + samples;
      var x = below ? 0 : (s - start) / samples * SPAN;
      var width = below ? SPAN : n / samples * SPAN;
      if (!shown || width < MIN) { g.style.display = "none"; continue; }
      g.style.display = "";
      g.setAttribute("class", below ? "above" : "");
      var rect = g.querySelector("rect"), text = g.querySelector("text");
      rect.setAttribute("x", MARGIN + x);
      rect.setAttribute("width", width);
      text.setAttribute("x", MARGIN + x + 3);
      text.textContent = label(g.getAttribute("data-name"), width);
    }
    reset.style.display = depth > 0 ? "inline" : "none";
  }
  for (var i = 0; i < boxes.length; i++) {
    boxes[i].addEventListener("click", function () {
      zoom(+this.getAttribute("data-start"), +this.getAttribute("data-samples"),
           +this.getAttribute("data-depth"));
    });
  }
  reset.addEventListener("click", function () { zoom(0, total, 0); });
})();"##;

fn zoom_script() -> String {
    SCRIPT
        .replace("@MARGIN", &MARGIN.to_string())
        .replace("@SPAN", &(WIDTH - 2.0 * MARGIN).to_string())
        .replace("@MIN", &MIN_BOX_WIDTH.to_string())
        .replace("@CHAR", &CHAR_WIDTH.to_string())
}

// Returns as much of `name` as fits in a box `width` pixels wide. A shortened
// name ends in `..`. Returns an empty string if not even three characters fit.
fn label(name: &str, width: f64) -> String {
    let fits = ((width - 6.0) / CHAR_WIDTH).floor();
    if fits < 3.0 {
        return String::new();
    }
    let fits = fits as usize;
    if name.chars().count() <= fits {
        return name.to_string();
    }
    let mut cut: String = name.chars().take(fits - 2).collect();
    cut.push_str("..");
    cut
}

// Returns a warm colour that only depends on the name, so that a function has
// the same colour in every flame graph.
fn color(name: &str) -> String {
    // FNV-1a.
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    let red = 215 + hash % 41;
    let green = 80 + (hash >> 16) % 150;
    let blue = 30 + (hash >> 32) % 50;
    format!("rgb({red},{green},{blue})")
}

fn xml_escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            // XML can't have these at all, and a viewer would refuse the file.
            '\n' | '\t' | '\r' => escaped.push(c),
            c if c.is_ascii_control() || matches!(c, '\u{fffe}' | '\u{ffff}') => {
                escaped.push('\u{fffd}')
            }
            c => escaped.push(c),
        }
    }
    escaped
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draw(folded: &str) -> (Option<Drawn>, String) {
        let mut out = Vec::new();
        let drawn = svg(folded, "99 Hz", &mut out).unwrap();
        (drawn, String::from_utf8(out).unwrap())
    }

    // The `<g>` element of the box with this name, attributes and all.
    fn box_named<'a>(svg: &'a str, name: &str) -> &'a str {
        svg.lines()
            .find(|line| line.starts_with(&format!("<g data-name=\"{name}\"")))
            .unwrap_or_else(|| panic!("no box for {name} in {svg}"))
    }

    #[test]
    fn draws_folded_stacks() {
        let (drawn, svg) = draw("bash;main;read 3\nsshd;main;poll 1\n");
        assert_eq!(
            drawn,
            Some(Drawn {
                stacks: 2,
                samples: 4
            })
        );
        assert!(svg.starts_with("<?xml"), "{svg}");
        assert!(svg.trim_end().ends_with("</svg>"), "{svg}");
        assert!(box_named(&svg, "all").contains("(4 samples, 100.00%)"));
        assert!(box_named(&svg, "poll").contains("(1 sample, 25.00%)"));
    }

    #[test]
    fn lays_boxes_out_by_share_and_name() {
        let (_, svg) = draw("b;y 1\na;x 2\na 1\n");
        // The height of five levels: the header, `all`, two levels of frames
        // and the bottom margin.
        assert!(svg.contains(r#"height="122""#), "{svg}");
        // `a` comes before `b` and takes three of the four samples.
        let a = box_named(&svg, "a");
        assert!(a.contains(r#"data-start="0" data-samples="3" data-depth="1""#));
        assert!(a.contains(r#"x="10.00" y="80.0" width="885.00""#), "{a}");
        let b = box_named(&svg, "b");
        assert!(
            b.contains(r#"data-start="3""#) && b.contains(r#"x="895.00""#),
            "{b}"
        );
        // `x` is one level above `a`.
        assert!(box_named(&svg, "x").contains(r#"x="10.00" y="64.0" width="590.00""#));
    }

    #[test]
    fn adds_up_repeated_stacks() {
        let (drawn, svg) = draw("a;b 2\na;b 3\n");
        assert_eq!(drawn.unwrap().samples, 5);
        assert!(box_named(&svg, "b").contains(r#"data-samples="5""#));
    }

    #[test]
    fn leaves_out_boxes_too_narrow_to_see() {
        let (_, svg) = draw("big 100000\nsmall;above 1\n");
        assert!(!svg.contains(r#"data-name="small""#), "{svg}");
        assert!(!svg.contains(r#"data-name="above""#), "{svg}");
    }

    // Names from `output` are escaped already, except for the last two, but
    // XML can't have any of these.
    #[test]
    fn replaces_characters_that_xml_cannot_have() {
        let (_, svg) = draw("a\0\x1b\x7f\u{fffe}\u{ffff}b 1\n");
        assert!(svg.contains(&format!("data-name=\"a{}b\"", "\u{fffd}".repeat(5))));
    }

    // A hostile host can send a stack with any number of frames.
    #[test]
    fn cuts_stacks_that_are_too_deep() {
        let (drawn, svg) = draw(&format!("{}a 1\n", "a;".repeat(1 << 20)));
        assert_eq!(drawn.unwrap().samples, 1);
        assert_eq!(svg.matches("<rect x=").count(), MAX_FRAMES + 1);
    }

    #[test]
    fn draws_counts_near_the_limit() {
        let max = u64::MAX;
        let (drawn, _) = draw(&format!("a;x {max}\na;y {max}\nb {max}\n"));
        assert_eq!(drawn.unwrap().samples, max);
    }

    #[test]
    fn draws_nothing_without_samples() {
        for folded in ["", "a 0\n", "no count\n", "a b\n"] {
            let (drawn, svg) = draw(folded);
            assert_eq!(drawn, None, "{folded}");
            assert!(svg.is_empty());
        }
    }

    #[test]
    fn skips_lines_without_a_count() {
        let (drawn, _) = draw("broken\na 2\n");
        assert_eq!(
            drawn,
            Some(Drawn {
                stacks: 1,
                samples: 2
            })
        );
    }

    #[test]
    fn cuts_long_names_to_fit() {
        assert_eq!(label("vfs_read", 100.0), "vfs_read");
        assert_eq!(label("generic_file_read_iter", 80.0), "generic_..");
        assert_eq!(label("vfs_read", 20.0), "");
        assert_eq!(label("ééééé", 36.0), "éé..");
    }

    // Traced names are untrusted. A browser runs any scripts in an SVG that it
    // opens, so names must stay plain text.
    #[test]
    fn escapes_traced_names() {
        let (_, svg) = draw("<script>alert(1)</script>;a\"b&c' 1\n");
        assert!(!svg.contains("<script>alert"), "{svg}");
        assert!(
            svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
            "{svg}"
        );
        assert!(svg.contains(r#"data-name="a&quot;b&amp;c&apos;""#), "{svg}");
        let mut out = Vec::new();
        super::svg("a 1\n", "<b>]]>", &mut out).unwrap();
        let drawn = String::from_utf8(out).unwrap();
        assert!(drawn.contains("&lt;b&gt;]]&gt;"), "{drawn}");
        assert_eq!(drawn.matches("<script>").count(), 1);
    }

    #[test]
    fn gives_the_script_the_layout() {
        assert!(zoom_script().contains("var MARGIN = 10, SPAN = 1180, MIN = 0.1, CHAR = 7.3;"));
        assert!(!zoom_script().contains('@'));
    }

    #[test]
    fn colors_depend_only_on_the_name() {
        assert_eq!(color("vfs_read"), color("vfs_read"));
        assert_ne!(color("vfs_read"), color("vfs_write"));
    }
}
