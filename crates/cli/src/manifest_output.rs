use std::io::{self, StdoutLock, Write};

use anstream::{AutoStream, ColorChoice};
use owo_colors::{OwoColorize, Style, colors::css::SlateGrey};
use serde_saphyr::granit_parser::{Event, Parser, ScalarStyle};

pub fn print_changes<I, S>(contents: I)
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut lock = anstream::stdout().lock();

    for content in contents {
        print_manifest(&mut lock, content.as_ref());
        let _ = writeln!(lock);
    }
}

pub fn print_manifest(lock: &mut AutoStream<StdoutLock<'static>>, manifest: &str) {
    if lock.current_choice() == ColorChoice::Never {
        let _ = lock.write_all(manifest.as_bytes());
    } else {
        let _ = write_highlighted(lock, manifest);
    }
}

// Color slices of the original document so quoting, escapes and line endings survive.
// If a remote manifest is malformed, print the rest verbatim.
fn write_highlighted(out: &mut impl Write, manifest: &str) -> io::Result<()> {
    let mut offset = 0;
    for (event, span) in Parser::new_from_str(manifest).map_while(Result::ok) {
        let (Some(start), Some(end)) = (span.start.byte_offset(), span.end.byte_offset()) else {
            continue;
        };
        if start < offset || start == end {
            continue;
        }
        let source = &manifest[start..end];
        let style = match event {
            Event::Comment { .. } => Style::new().fg::<SlateGrey>(),
            Event::Scalar {
                style: ScalarStyle::Literal { .. } | ScalarStyle::Folded { .. },
                ..
            } => continue,
            Event::Scalar { .. }
                if manifest[end..]
                    .trim_start_matches([' ', '\t'])
                    .starts_with(':') =>
            {
                Style::new().green()
            }
            Event::Scalar { .. }
                if source
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_punctuation())
                    && source.parse::<f64>().is_err() =>
            {
                Style::new().blue()
            }
            _ => continue,
        };
        out.write_all(&manifest.as_bytes()[offset..start])?;
        write!(out, "{}", source.style(style))?;
        offset = end;
    }
    out.write_all(&manifest.as_bytes()[offset..])
}

#[cfg(test)]
mod tests {
    use owo_colors::{OwoColorize, Style, colors::css::SlateGrey};

    use super::write_highlighted;

    #[test]
    fn highlights_yaml_without_changing_its_contents() {
        let input = "# 说明\r\nInstallers:\r\n- Version: '1.2.3' # note\r\n  Name: |\r\n    文本: # literal\r\n  Id: 123\r\n";
        let mut output = Vec::new();
        write_highlighted(&mut output, input).unwrap();
        assert_eq!(
            String::from_utf8(output).unwrap(),
            format!(
                "{}\r\n{}:\r\n- {}: {} {}\r\n  {}: |\r\n    文本: # literal\r\n  {}: 123\r\n",
                "# 说明".style(Style::new().fg::<SlateGrey>()),
                "Installers".style(Style::new().green()),
                "Version".style(Style::new().green()),
                "'1.2.3'".style(Style::new().blue()),
                "# note".style(Style::new().fg::<SlateGrey>()),
                "Name".style(Style::new().green()),
                "Id".style(Style::new().green())
            )
        );
    }

    #[test]
    fn preserves_unparseable_suffix() {
        let mut output = Vec::new();
        write_highlighted(&mut output, "Name: 'unterminated").unwrap();
        assert!(output.ends_with(b": 'unterminated"));
    }
}
