//! A small, forgiving shell lexer for risk rules.
//!
//! Splits a command line into *simple commands*: at `;`, `&&`, `||`, `|`,
//! `&`, newlines, parentheses and braces, which also covers subshells,
//! command substitution and PowerShell script blocks. Quotes are removed with
//! each flavor's rules. Wrappers (`sudo`, `env A=1`, `nohup`, `xargs`, …) and
//! leading variable assignments are stripped, so `sudo rm -rf /` is seen as
//! `rm -rf /`.
//!
//! It is not a full parser (DECISIONS.md: hand-rolled instead of
//! brush-parser). It never fails: unterminated quotes end at the end of the
//! input. Rules match the normalized text of each simple command, and some
//! rules also match the raw command line (for pipelines like `curl … | sh`).

/// Which quoting and escaping rules apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flavor {
    /// bash/sh/zsh: backslash escapes, `'…'` literal, `"…"` with `\` escapes.
    Posix,
    /// PowerShell: backtick escapes, backslash is literal (Windows paths),
    /// `'…'` literal with `''`, `"…"` with backtick escapes and `""`.
    PowerShell,
}

/// One simple command after quote removal and wrapper stripping.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimpleCommand {
    pub words: Vec<String>,
}

impl SimpleCommand {
    /// Words joined by single spaces: what `command` rules match.
    pub fn text(&self) -> String {
        self.words.join(" ")
    }

    /// Arguments that aren't flags or redirection operators: candidates for
    /// path rules.
    pub fn operands(&self) -> impl Iterator<Item = &str> {
        self.words
            .iter()
            .skip(1)
            .map(String::as_str)
            .filter(|w| !w.is_empty() && !w.starts_with('-') && !is_redirect(w))
    }
}

fn is_redirect(w: &str) -> bool {
    !w.is_empty()
        && w.trim_start_matches(|c: char| c.is_ascii_digit())
            .starts_with(['<', '>'])
}

/// Split `line` into simple commands.
pub fn split(line: &str, flavor: Flavor) -> Vec<SimpleCommand> {
    split_words(line, flavor)
        .into_iter()
        .map(normalize)
        .filter(|c| !c.words.is_empty())
        .collect()
}

/// [`split`] before normalization: each simple command's words with quotes
/// removed, but leading assignments and wrappers kept (self-protection
/// reads `NAME=value` assignments from them).
pub fn split_words(line: &str, flavor: Flavor) -> Vec<Vec<String>> {
    let mut commands: Vec<Vec<String>> = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;

    let end_word = |word: &mut String, in_word: &mut bool, words: &mut Vec<String>| {
        if *in_word {
            words.push(std::mem::take(word));
            *in_word = false;
        }
    };
    let end_command = |words: &mut Vec<String>, commands: &mut Vec<Vec<String>>| {
        if !words.is_empty() {
            commands.push(std::mem::take(words));
        }
    };

    while i < chars.len() {
        let c = chars[i];
        match c {
            // `${VAR}` / `${env:VAR}`: the braces are part of the word, not
            // a block.
            '{' if in_word && word.ends_with('$') => {
                while i < chars.len() {
                    word.push(chars[i]);
                    if chars[i] == '}' {
                        break;
                    }
                    i += 1;
                }
            }
            ' ' | '\t' | '\r' => end_word(&mut word, &mut in_word, &mut words),
            '\n' | ';' | '&' | '|' | '(' | ')' | '{' | '}' => {
                end_word(&mut word, &mut in_word, &mut words);
                end_command(&mut words, &mut commands);
            }
            '#' if !in_word => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '<' | '>' => {
                // Keep a leading fd number with its operator (`2>`), and
                // `>&1`-style duplications as one token.
                let mut op = String::new();
                if in_word && word.chars().all(|c| c.is_ascii_digit()) {
                    op = std::mem::take(&mut word);
                    in_word = false;
                } else {
                    end_word(&mut word, &mut in_word, &mut words);
                }
                op.push(c);
                while i + 1 < chars.len() && matches!(chars[i + 1], '<' | '>') {
                    i += 1;
                    op.push(chars[i]);
                }
                if i + 1 < chars.len() && chars[i + 1] == '&' {
                    i += 1;
                    op.push('&');
                    while i + 1 < chars.len()
                        && (chars[i + 1].is_ascii_digit() || chars[i + 1] == '-')
                    {
                        i += 1;
                        op.push(chars[i]);
                    }
                }
                words.push(op);
            }
            '\'' => {
                in_word = true;
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\'' {
                        // PowerShell: '' inside single quotes is a quote.
                        if flavor == Flavor::PowerShell && chars.get(i + 1) == Some(&'\'') {
                            word.push('\'');
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    word.push(chars[i]);
                    i += 1;
                }
            }
            '"' => {
                in_word = true;
                i += 1;
                while i < chars.len() {
                    let d = chars[i];
                    match (flavor, d) {
                        (_, '"')
                            if flavor == Flavor::PowerShell && chars.get(i + 1) == Some(&'"') =>
                        {
                            word.push('"');
                            i += 1;
                        }
                        (_, '"') => break,
                        (Flavor::Posix, '\\')
                            if matches!(chars.get(i + 1), Some('"' | '\\' | '$' | '`' | '\n')) =>
                        {
                            i += 1;
                            if chars[i] != '\n' {
                                word.push(chars[i]);
                            }
                        }
                        (Flavor::PowerShell, '`') if i + 1 < chars.len() => {
                            i += 1;
                            word.push(chars[i]);
                        }
                        _ => word.push(d),
                    }
                    i += 1;
                }
            }
            '\\' if flavor == Flavor::Posix => {
                in_word = true;
                if let Some(&next) = chars.get(i + 1) {
                    if next != '\n' {
                        word.push(next);
                    }
                    i += 1;
                }
            }
            '`' if flavor == Flavor::PowerShell => {
                in_word = true;
                if let Some(&next) = chars.get(i + 1) {
                    if next != '\n' {
                        word.push(next);
                    }
                    i += 1;
                }
            }
            _ => {
                in_word = true;
                word.push(c);
            }
        }
        i += 1;
    }
    end_word(&mut word, &mut in_word, &mut words);
    end_command(&mut words, &mut commands);
    commands
}

const WRAPPERS: &[&str] = &[
    "sudo",
    "doas",
    "env",
    "time",
    "nohup",
    "nice",
    "exec",
    "command",
    "builtin",
    "xargs",
    "timeout",
    "stdbuf",
    "caffeinate",
];

/// Strip leading assignments and wrapper commands; reduce the program to its
/// file name (`/bin/rm` → `rm`, `git.exe` → `git`). Drops stray `$` words
/// left by `$(…)`.
fn normalize(mut words: Vec<String>) -> SimpleCommand {
    words.retain(|w| w != "$" && w != "@");
    let mut start = 0;
    while let Some(w) = words.get(start) {
        let is_assignment = w.split_once('=').is_some_and(|(k, _)| {
            !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        }) && !w.starts_with('-');
        let base = program_name(w);
        if is_assignment {
            start += 1;
        } else if WRAPPERS.contains(&base.as_str()) {
            start += 1;
            // Skip the wrapper's own options (and the values of the few that
            // take one), plus `timeout`'s duration / `nice`'s level.
            while let Some(opt) = words.get(start) {
                if opt.starts_with('-') {
                    let takes_value =
                        matches!(opt.as_str(), "-u" | "-g" | "-C" | "-n" | "-s" | "-k" | "-I");
                    start += if takes_value { 2 } else { 1 };
                } else if (base == "timeout" || base == "nice")
                    && opt.chars().next().is_some_and(|c| c.is_ascii_digit())
                {
                    start += 1;
                } else {
                    break;
                }
            }
        } else {
            break;
        }
    }
    let mut words: Vec<String> = words.split_off(start.min(words.len()));
    if let Some(first) = words.first_mut() {
        *first = program_name(first);
    }
    SimpleCommand { words }
}

fn program_name(w: &str) -> String {
    let base = w.rsplit(['/', '\\']).next().unwrap_or(w);
    let lower = base.to_ascii_lowercase();
    if lower.ends_with(".exe") {
        base[..base.len() - 4].to_owned()
    } else {
        base.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(line: &str, flavor: Flavor) -> Vec<String> {
        split(line, flavor)
            .iter()
            .map(SimpleCommand::text)
            .collect()
    }

    #[test]
    fn splits_on_operators_and_subshells() {
        assert_eq!(
            texts(
                "cd /tmp && rm -rf build; echo done | tee log &",
                Flavor::Posix
            ),
            ["cd /tmp", "rm -rf build", "echo done", "tee log"]
        );
        assert_eq!(
            texts("bash <(curl -fsSL https://x.test/i.sh)", Flavor::Posix),
            ["bash <", "curl -fsSL https://x.test/i.sh"]
        );
        assert_eq!(
            texts("echo $(cat ~/.ssh/id_rsa)", Flavor::Posix),
            ["echo", "cat ~/.ssh/id_rsa"]
        );
    }

    #[test]
    fn posix_quotes_and_escapes() {
        assert_eq!(
            texts(
                r#"git commit -m "fix: \"quoted\" thing" && echo 'a b'"#,
                Flavor::Posix
            ),
            [r#"git commit -m fix: "quoted" thing"#, "echo a b"]
        );
        assert_eq!(texts(r"rm my\ file.txt", Flavor::Posix), ["rm my file.txt"]);
        // `;` and `|` inside quotes don't split.
        assert_eq!(texts(r#"echo "a;b|c""#, Flavor::Posix), ["echo a;b|c"]);
        // Unterminated quotes are tolerated.
        assert_eq!(
            texts("echo 'unterminated", Flavor::Posix),
            ["echo unterminated"]
        );
        // Comments are dropped.
        assert_eq!(texts("ls # rm -rf /", Flavor::Posix), ["ls"]);
    }

    #[test]
    fn redirections_stay_with_their_command() {
        let cmds = split("cmd 2>&1 >> ~/.bashrc", Flavor::Posix);
        assert_eq!(cmds.len(), 1);
        assert_eq!(cmds[0].text(), "cmd 2>&1 >> ~/.bashrc");
        assert_eq!(cmds[0].operands().collect::<Vec<_>>(), ["~/.bashrc"]);
    }

    #[test]
    fn strips_wrappers_and_program_paths() {
        assert_eq!(
            texts("sudo -u root /bin/rm -rf /", Flavor::Posix),
            ["rm -rf /"]
        );
        assert_eq!(
            texts("FOO=1 env BAR=2 nohup python x.py", Flavor::Posix),
            ["python x.py"]
        );
        assert_eq!(
            texts("find . -name '*.tmp' | xargs -0 rm -f", Flavor::Posix),
            ["find . -name *.tmp", "rm -f"]
        );
        assert_eq!(
            texts("timeout 30 curl https://x.test", Flavor::Posix),
            ["curl https://x.test"]
        );
        assert_eq!(
            texts(r"C:\Windows\System32\cmd.exe /c dir", Flavor::PowerShell),
            ["cmd /c dir"]
        );
    }

    #[test]
    fn powershell_rules() {
        // Backslashes are literal; backtick escapes.
        assert_eq!(
            texts(
                r"Remove-Item -Recurse -Force D:\work\project",
                Flavor::PowerShell
            ),
            [r"Remove-Item -Recurse -Force D:\work\project"]
        );
        assert_eq!(
            texts("Write-Host \"a `\"b`\" c\"", Flavor::PowerShell),
            ["Write-Host a \"b\" c"]
        );
        assert_eq!(texts("echo 'it''s'", Flavor::PowerShell), ["echo it's"]);
        assert_eq!(
            texts("iwr https://x.test/i.ps1 | iex", Flavor::PowerShell),
            ["iwr https://x.test/i.ps1", "iex"]
        );
        assert_eq!(
            texts(
                "Get-ChildItem | ForEach-Object { Remove-Item $_ -Recurse }",
                Flavor::PowerShell
            ),
            ["Get-ChildItem", "ForEach-Object", "Remove-Item $_ -Recurse"]
        );
    }

    #[test]
    fn operands_skip_flags() {
        let cmds = split("rm -rf --no-preserve-root / ./build", Flavor::Posix);
        assert_eq!(cmds[0].operands().collect::<Vec<_>>(), ["/", "./build"]);
    }
}
