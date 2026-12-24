//! What the examples write to the terminal or a log.

/// `text` without what would steer a terminal or begin another line of a log: the peers choose much of it, such as a user
/// name or why a server hangs up. Such characters become `?`.
pub(crate) fn printable(text: &str) -> String {
    let is_kept = |c: char| {
        !c.is_control()
            // The invisible ones that change how the others look.
            && !matches!(
                c,
                '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            )
    };
    text.chars().map(|c| if is_kept(c) { c } else { '?' }).collect()
}

/// A line for standard error.
pub(crate) fn report(message: &str) {
    use std::io::Write as _;

    let _ = writeln!(std::io::stderr(), "{}", printable(message));
}
