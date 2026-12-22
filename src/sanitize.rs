//! Character-by-character terminal output sanitizer and prompt command formatter.

use std::fmt::{self, Write as _};

use crate::types::{ValidatedCommand, ValidatedCwd};

/// Result of sanitizing untrusted text for terminal display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedText {
    text: String,
    was_modified: bool,
}

impl SanitizedText {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn into_string(self) -> String {
        self.text
    }

    pub const fn was_modified(&self) -> bool {
        self.was_modified
    }
}

impl fmt::Display for SanitizedText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Escape control, ANSI, bidi, zero-width/BOM, and Unicode line/paragraph
/// separator characters one codepoint at a time so untrusted text cannot spoof
/// or manipulate the operator's terminal.
pub fn sanitize_for_terminal(input: &str) -> SanitizedText {
    let mut out = String::with_capacity(input.len());
    let mut was_modified = false;

    for ch in input.chars() {
        let code = ch as u32;
        if is_c0_or_del(ch) {
            was_modified = true;
            let _ = write!(out, "\\x{code:02x}");
        } else if is_unsafe_unicode_control(ch) {
            was_modified = true;
            let _ = write!(out, "\\u{{{code:04x}}}");
        } else {
            out.push(ch);
        }
    }

    SanitizedText {
        text: out,
        was_modified,
    }
}

const fn is_c0_or_del(ch: char) -> bool {
    matches!(ch, '\u{0000}'..='\u{001F}' | '\u{007F}')
}

const fn is_unsafe_unicode_control(ch: char) -> bool {
    matches!(
        ch,
        // C1 controls
        '\u{0080}'..='\u{009F}'
        // Arabic Letter Mark
        | '\u{061C}'
        // Zero-width space / joiners
        | '\u{200B}'..='\u{200D}'
        // Left-to-right / right-to-left marks
        | '\u{200E}'..='\u{200F}'
        // Line / paragraph separators
        | '\u{2028}'..='\u{2029}'
        // Bidi embeddings / overrides / pop
        | '\u{202A}'..='\u{202E}'
        // Bidi isolates
        | '\u{2066}'..='\u{2069}'
        // Byte Order Mark / ZWNBSP
        | '\u{FEFF}'
    )
}

/// Render a sanitized `CWD` and `CMD` summary for the operator prompt.
///
/// Whenever `cwd` or any argument required sanitization, is empty, or contains
/// whitespace or quotes, an explicit indexed `argv[i]` table is appended so
/// argument boundaries and escaped characters remain unmistakable.
pub fn format_command_for_prompt(cwd: &ValidatedCwd, cmd: &ValidatedCommand) -> String {
    let safe_cwd = sanitize_for_terminal(cwd.as_str());
    let raw_args: Vec<&str> = cmd.argv_iter().collect();
    let safe_args: Vec<SanitizedText> = raw_args
        .iter()
        .map(|arg| sanitize_for_terminal(arg))
        .collect();

    let mut out = String::new();
    if safe_cwd.was_modified() {
        let _ = writeln!(out, "CWD: {} (sanitized)", safe_cwd.as_str());
    } else {
        let _ = writeln!(out, "CWD: {}", safe_cwd.as_str());
    }

    out.push_str("CMD: ");
    for (idx, safe) in safe_args.iter().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        let token = safe.as_str();
        if needs_posix_quoting(token, safe.was_modified()) {
            push_posix_single_quoted(&mut out, token);
        } else {
            out.push_str(token);
        }
    }

    let show_table = safe_cwd.was_modified()
        || raw_args.iter().zip(&safe_args).any(|(raw, safe)| {
            safe.was_modified()
                || raw.is_empty()
                || raw
                    .chars()
                    .any(|c| c.is_whitespace() || c == '\'' || c == '"')
        });

    if show_table {
        for (idx, safe) in safe_args.iter().enumerate() {
            out.push('\n');
            let _ = write!(out, "  argv[{idx}]: ");
            push_posix_single_quoted(&mut out, safe.as_str());
            if safe.was_modified() {
                out.push_str(" (sanitized)");
            }
        }
    }

    out
}

fn needs_posix_quoting(token: &str, was_modified: bool) -> bool {
    if was_modified || token.is_empty() {
        return true;
    }
    token.chars().any(|c| {
        c.is_whitespace()
            || matches!(
                c,
                '\'' | '"'
                    | '\\'
                    | '$'
                    | '`'
                    | '!'
                    | '&'
                    | '|'
                    | ';'
                    | '<'
                    | '>'
                    | '('
                    | ')'
                    | '{'
                    | '}'
                    | '['
                    | ']'
                    | '*'
                    | '?'
                    | '#'
                    | '~'
            )
    })
}

fn push_posix_single_quoted(out: &mut String, s: &str) {
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_terminal_safe(s: &str) {
        for ch in s.chars() {
            assert!(
                !is_c0_or_del(ch) && !is_unsafe_unicode_control(ch),
                "sanitized output still contained unsafe character U+{:04X}",
                ch as u32
            );
        }
    }

    #[test]
    fn preserves_plain_ascii_and_valid_utf8() {
        let plain = "systemctl restart nginx --now";
        let res = sanitize_for_terminal(plain);
        assert_eq!(res.as_str(), plain);
        assert!(!res.was_modified());
        assert_eq!(res.to_string(), plain);

        let unicode = "café 日本語 🦀 naïve";
        let res = sanitize_for_terminal(unicode);
        assert_eq!(res.as_str(), unicode);
        assert!(!res.was_modified());
        assert_eq!(res.into_string(), unicode);
    }

    #[test]
    fn escapes_ansi_csi_osc_and_carriage_return_spoofing() {
        let csi = "\x1b[31mred\x1b[0m";
        let res = sanitize_for_terminal(csi);
        assert!(res.was_modified());
        assert_eq!(res.as_str(), r"\x1b[31mred\x1b[0m");
        assert_terminal_safe(res.as_str());

        let osc = "\x1b]0;fake title\x07cmd";
        let res = sanitize_for_terminal(osc);
        assert!(res.was_modified());
        assert_eq!(res.as_str(), r"\x1b]0;fake title\x07cmd");
        assert_terminal_safe(res.as_str());

        // Broken / nested ESC sequence cannot evade character-by-character escaping
        let nested = "\x1b\x1b[2K\rls -la";
        let res = sanitize_for_terminal(nested);
        assert!(res.was_modified());
        assert_eq!(res.as_str(), r"\x1b\x1b[2K\x0dls -la");
        assert_terminal_safe(res.as_str());
    }

    #[test]
    fn escapes_all_c0_del_and_c1_controls() {
        for code in 0x00u32..=0x1F {
            let ch = char::from_u32(code).unwrap();
            let input = ch.to_string();
            let res = sanitize_for_terminal(&input);
            assert!(res.was_modified());
            assert_eq!(res.as_str(), format!("\\x{code:02x}"));
            assert_terminal_safe(res.as_str());
        }

        let del = sanitize_for_terminal("\x7f");
        assert!(del.was_modified());
        assert_eq!(del.as_str(), r"\x7f");
        assert_terminal_safe(del.as_str());

        // 8-bit C1 CSI (\u{009B}) and all other C1 controls
        for code in 0x80u32..=0x9F {
            let ch = char::from_u32(code).unwrap();
            let input = ch.to_string();
            let res = sanitize_for_terminal(&input);
            assert!(res.was_modified());
            assert_eq!(res.as_str(), format!("\\u{{{code:04x}}}"));
            assert_terminal_safe(res.as_str());
        }
    }

    #[test]
    fn escapes_bidi_zero_width_bom_and_line_paragraph_separators() {
        let mut chars: Vec<char> = vec![
            '\u{061C}', // ALM
            '\u{200B}', // ZWSP
            '\u{200C}', // ZWNJ
            '\u{200D}', // ZWJ
            '\u{200E}', // LRM
            '\u{200F}', // RLM
            '\u{2028}', // Line separator
            '\u{2029}', // Paragraph separator
            '\u{FEFF}', // BOM
        ];
        chars.extend('\u{202A}'..='\u{202E}');
        chars.extend('\u{2066}'..='\u{2069}');

        for ch in chars {
            let code = ch as u32;
            let input = format!("a{ch}b");
            let res = sanitize_for_terminal(&input);
            assert!(res.was_modified(), "expected modification for U+{code:04X}");
            assert_eq!(res.as_str(), format!("a\\u{{{code:04x}}}b"));
            assert_terminal_safe(res.as_str());
        }
    }

    #[test]
    fn format_command_simple_omits_indexed_table() {
        let cwd = ValidatedCwd::try_from_str("/etc/nginx").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec![
            "systemctl".to_owned(),
            "restart".to_owned(),
            "nginx".to_owned(),
        ])
        .unwrap();

        let rendered = format_command_for_prompt(&cwd, &cmd);
        assert_eq!(rendered, "CWD: /etc/nginx\nCMD: systemctl restart nginx");

        // Shell metacharacters are single-quoted on CMD line
        let meta_cmd =
            ValidatedCommand::try_from_argv(vec!["echo".to_owned(), "$HOME;id".to_owned()])
                .unwrap();
        assert_eq!(
            format_command_for_prompt(&cwd, &meta_cmd),
            "CWD: /etc/nginx\nCMD: echo '$HOME;id'"
        );
    }

    #[test]
    fn format_command_triggers_indexed_table_on_empty_whitespace_quotes_or_sanitized() {
        // 1. Empty arg
        let cwd = ValidatedCwd::try_from_str("/tmp").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec![
            "grep".to_owned(),
            String::new(),
            "/etc/hosts".to_owned(),
        ])
        .unwrap();
        let rendered = format_command_for_prompt(&cwd, &cmd);
        assert_eq!(
            rendered,
            "CWD: /tmp\nCMD: grep '' /etc/hosts\n  argv[0]: 'grep'\n  argv[1]: ''\n  argv[2]: '/etc/hosts'"
        );

        // 2. Whitespace and single/double quotes
        let cmd = ValidatedCommand::try_from_argv(vec![
            "echo".to_owned(),
            "hello world".to_owned(),
            "it's \"quoted\"".to_owned(),
        ])
        .unwrap();
        let rendered = format_command_for_prompt(&cwd, &cmd);
        assert_eq!(
            rendered,
            "CWD: /tmp\nCMD: echo 'hello world' 'it'\\''s \"quoted\"'\n  argv[0]: 'echo'\n  argv[1]: 'hello world'\n  argv[2]: 'it'\\''s \"quoted\"'"
        );

        // 3. Sanitized arg flags (sanitized)
        let cmd =
            ValidatedCommand::try_from_argv(vec!["echo".to_owned(), "safe\x1b[31mred".to_owned()])
                .unwrap();
        let rendered = format_command_for_prompt(&cwd, &cmd);
        assert_eq!(
            rendered,
            "CWD: /tmp\nCMD: echo 'safe\\x1b[31mred'\n  argv[0]: 'echo'\n  argv[1]: 'safe\\x1b[31mred' (sanitized)"
        );

        // 4. Sanitized CWD flags CWD (sanitized) and renders table
        let sneaky_cwd = ValidatedCwd::try_from_str("/tmp/dir\u{202E}evil").unwrap();
        let cmd = ValidatedCommand::try_from_argv(vec!["ls".to_owned()]).unwrap();
        let rendered = format_command_for_prompt(&sneaky_cwd, &cmd);
        assert_eq!(
            rendered,
            "CWD: /tmp/dir\\u{202e}evil (sanitized)\nCMD: ls\n  argv[0]: 'ls'"
        );
    }
}
