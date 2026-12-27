//! Removes secrets from text before it leaves the machine. Command lines
//! carry passwords, tokens and keys more often than they should
//! (`--password=…`, `https://user:pass@host`, `Authorization: Bearer …`),
//! and paths carry the Windows account name.
//!
//! Best effort, by shape: it cannot know every secret, so the consent text
//! says command lines are sent and offers to leave them out entirely.

const MASK: &str = "[redacted]";

/// Key names whose value is a secret, compared without `-`, `_`, `.` and
/// case, when the name contains one of these…
const SECRET_PARTS: [&str; 13] = [
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
    "credential",
    "auth",
    "cookie",
    "session",
    "connectionstring",
];
/// …or is exactly one of these.
const SECRET_NAMES: [&str; 6] = ["pass", "pw", "key", "sig", "sas", "p"];

/// Prefixes of well-known API keys and tokens.
const TOKEN_PREFIXES: [&str; 16] = [
    "sk-",
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "github_pat_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xapp-",
    "npm_",
    "hf_",
];

fn is_secret_name(name: &str) -> bool {
    let key: String = name
        .chars()
        .filter(|c| !matches!(c, '-' | '_' | '.'))
        .flat_map(char::to_lowercase)
        .collect();
    !key.is_empty()
        && (SECRET_NAMES.contains(&key.as_str()) || SECRET_PARTS.iter().any(|p| key.contains(p)))
}

/// Characters of a `name` before `=`.
fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')
}

/// Whether another `name=value` part follows (`;Database=d`, `&state=2`). A
/// separator before anything else may belong to the value (`pass;word`).
fn part_follows(text: &str) -> bool {
    text.strip_prefix(['&', ';', ',']).is_some_and(|rest| {
        let name = rest.trim_start_matches(name_char);
        name.len() < rest.len() && name.starts_with('=')
    })
}

/// A quote character of a command line, a shell or a connection string.
fn is_quote(c: char) -> bool {
    matches!(c, '"' | '\'')
}

/// Characters that take a quote's meaning away for one of the shells.
fn escapes(c: char) -> bool {
    matches!(c, '\\' | '`' | '^')
}

/// Quotes and what escapes them, around a word (`\"--name\"`, `^"v^"`).
fn wraps(c: char) -> bool {
    is_quote(c) || escapes(c)
}

/// Whether an argument ends before `next`.
fn argument_ends(next: Option<char>) -> bool {
    next.is_none_or(char::is_whitespace)
}

fn char_before(text: &str, at: usize) -> Option<char> {
    text[..at].chars().next_back()
}

/// The quotes of the current line, read up to some place in it. Windows
/// programs, cmd, PowerShell and connection strings read quotes differently;
/// `unclear` says that they may disagree about this place.
#[derive(Debug, Clone, Copy, Default)]
struct Quotes {
    open: Option<char>,
    unclear: bool,
    /// `unclear` as it was before the open apostrophe.
    before: bool,
}

impl Quotes {
    /// Reads on over `text[from..to]`.
    fn read(&mut self, text: &str, from: usize, to: usize) {
        for (i, c) in text[from..to].char_indices() {
            let at = from + i;
            if matches!(c, '\r' | '\n') {
                *self = Self::default();
            }
            if !is_quote(c) {
                continue;
            }
            let before = char_before(text, at);
            let next = text[at + 1..].chars().next();
            // An apostrophe opens a quote only where a value starts, not
            // inside a word (`O'Brien`).
            let starts = |c: Option<char>| {
                argument_ends(c) || matches!(c, Some('=' | ':' | ';' | ',' | '"'))
            };
            if before.is_some_and(escapes) {
                self.unclear = true;
            } else if self.open == Some(c) {
                self.open = None;
                if c == '\'' {
                    self.unclear = self.before;
                }
                // An empty argument (`""`) is clear, other doubled quotes not.
                let empty =
                    before == Some(c) && starts(char_before(text, at - 1)) && argument_ends(next);
                // So is a quote that closes in the middle of a word.
                let ends = argument_ends(next) || matches!(next, Some('&' | ';' | ','));
                self.unclear |= (before == Some(c) && !empty) || !ends;
            } else if self.open.is_some() {
                // `"it's"` is clear, `'say "x"'` is not.
                self.before |= c == '"';
            } else if c == '"' {
                self.open = Some(c);
            } else if starts(before) {
                *self = Self {
                    open: Some(c),
                    unclear: true,
                    before: self.unclear,
                };
            }
        }
    }
}

/// How a secret value stands in its line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    /// An argument, or the rest of one after `--name=`.
    Argument,
    /// The same, with the quote opened before the name (`"--name=v"`).
    QuotedArgument,
    /// One of several `name=value` parts (URL, connection string).
    Part,
    /// The same, in a word that starts with the quote (`"Server=x;Password=v"`).
    QuotedPart,
}

/// The part of `text` from `start` on that may belong to a secret value there.
///
/// Programs disagree about doubled, escaped and nested quotes, so this never
/// guesses: a quote ends the value only when every reading agrees, otherwise
/// the value runs to the end of the line. Hiding too much is harmless.
fn secret_value(text: &str, start: usize, place: Place, quotes: Quotes) -> (usize, usize) {
    let line = &text[start..];
    let line = &line[..line.find(['\r', '\n']).unwrap_or(line.len())];
    let word_end = line.find(char::is_whitespace).unwrap_or(line.len());
    let shown = usize::from(line.len() > 1 && line.starts_with(is_quote));
    let everything = (start + shown, start + line.len());
    let part = matches!(place, Place::Part | Place::QuotedPart);
    let inside = quotes.open.is_some() || quotes.unclear;

    // Where `mark`, opened before `from`, closes for every reader.
    let closing = |from: usize, mark: char| {
        let at = from + line[from..].find(mark)?;
        let next = &line[at + 1..];
        let ends = argument_ends(next.chars().next()) || (part && part_follows(next));
        let sure = !char_before(line, at).is_some_and(escapes)
            && (mark == '"' || !line[from..at].contains('"'));
        (ends && sure).then_some(start + at)
    };

    if place == Place::QuotedArgument {
        return match quotes.open {
            Some(mark) if !quotes.unclear => {
                closing(0, mark).map_or(everything, |end| (start, end))
            }
            _ => everything,
        };
    }
    let quote = line.find(is_quote);
    let limit = if part && inside { line.len() } else { word_end };
    if part
        && let Some((end, _)) = line[..quote.map_or(limit, |q| q.min(limit))]
            .match_indices(['&', ';', ','])
            .find(|(at, _)| part_follows(&line[*at..]))
    {
        return (start, start + end);
    }
    let Some(at) = quote.filter(|q| *q < limit) else {
        return (start, start + limit);
    };
    if quotes.unclear || char_before(line, at).is_some_and(escapes) {
        return everything;
    }
    let mark = if line[at..].starts_with('"') {
        '"'
    } else {
        '\''
    };
    match quotes.open {
        None => {
            let from = if at == 0 { 1 } else { 0 };
            closing(at + 1, mark).map_or(everything, |end| (start + from, end))
        }
        Some(open) if place == Place::QuotedPart && open == mark => {
            closing(at, mark).map_or(everything, |end| (start, end))
        }
        // The quote around a command, unless another one follows.
        Some(open) => {
            let last = open == mark
                && argument_ends(line[at + 1..].chars().next())
                && !line[at + 1..].contains(is_quote);
            if last {
                (start, start + at)
            } else {
                everything
            }
        }
    }
}

/// What [`redact`] does, with the account name to hide given explicitly.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    /// Replaced by `<user>` wherever it appears (3 characters or more).
    pub user_name: Option<String>,
}

impl Redactor {
    /// Hides the current Windows account (`%USERNAME%`) too.
    pub fn for_current_user() -> Self {
        Self {
            user_name: std::env::var("USERNAME").ok(),
        }
    }

    pub fn redact(&self, text: &str) -> String {
        self.hide_user(&hide_known_tokens(&hide_secrets(text)))
    }

    fn hide_user(&self, text: &str) -> String {
        let mut text = user_profile_paths(text);
        if let Some(name) = self.user_name.as_deref().filter(|n| n.chars().count() >= 3) {
            text = replace_ignore_case(&text, name, "<user>");
        }
        text
    }
}

/// `redact` with the current account hidden.
pub fn redact(text: &str) -> String {
    Redactor::for_current_user().redact(text)
}

/// Masks passwords, tokens and keys, word by word.
fn hide_secrets(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut quotes = Quotes::default();
    let mut at = 0;
    // The place of a secret whose name was the word before.
    let mut named: Option<Place> = None;
    while at < text.len() {
        let rest = &text[at..];
        let space = rest.len() - rest.trim_start().len();
        out.push_str(&rest[..space]);
        quotes.read(text, at, at + space);
        at += space;
        let rest = &text[at..];
        let word = &rest[..rest.find(char::is_whitespace).unwrap_or(rest.len())];
        if word.is_empty() {
            break;
        }

        let bare = word.trim_matches(wraps);
        let known = looks_like_token(bare);
        if let Some(place) = named.take()
            && !word.starts_with('-')
            && let (start, end) = secret_value(text, at, place, quotes)
            // `--auth Bearer abc`: the secret is one word further.
            && !(is_scheme(bare) && end <= at + word.len())
        {
            out.push_str(&text[at..start]);
            if end > start {
                out.push_str(MASK);
            } else if start == at {
                // Only the quote around the name: the value is still to come.
                out.push_str(word);
                named = Some(Place::Argument);
            }
            let end = if end == at { at + word.len() } else { end };
            quotes.read(text, at, end);
            at = end;
            continue;
        }

        let secret = named_secret(word);
        if let Some((user, host)) = url_credentials(word)
            && secret.is_none_or(|(value, _)| user < value)
        {
            // A known token before the address goes too.
            if !known {
                out.push_str(&word[..user]);
            }
            out.push_str(MASK);
            quotes.read(text, at, at + host);
            at += host;
        } else if let Some((value, place)) = secret {
            let value = at + value;
            quotes.read(text, at, value);
            // An apostrophe inside the word before the name (`x'--name=a b'`)
            // opens a quote for some; one that closed a value does not.
            let lead = &text[at..value];
            let inside_word = !argument_ends(char_before(text, at));
            let lead = lead
                .strip_prefix(is_quote)
                .filter(|_| inside_word)
                .unwrap_or(lead);
            let place = if quotes.open.is_none() && lead.contains(is_quote) {
                quotes.unclear = true;
                Place::QuotedArgument
            } else {
                place
            };
            let (start, mut end) = secret_value(text, value, place, quotes);
            // `Authorization=Bearer abc`: the secret is the next word.
            if is_scheme(&text[start..end]) && text[end..].starts_with([' ', '\t']) {
                end = start;
            }
            // The name is not shown when it is part of a known token.
            if !known {
                out.push_str(&text[at..start]);
            }
            if known || end > start {
                out.push_str(MASK);
            }
            quotes.read(text, value, end);
            at = end;
            // `"/password:" abc`: the secret may be the next word.
            if value == end && text[value..].starts_with(is_quote) {
                named = Some(Place::Argument);
            }
        } else {
            quotes.read(text, at, at + word.len());
            if is_secret_flag(word) || is_scheme(bare) {
                // `"--password my secret"` as one argument.
                let quoted = word.trim_start_matches(escapes).starts_with(is_quote)
                    && !word.ends_with(is_quote);
                named = Some(if quoted {
                    Place::QuotedArgument
                } else {
                    Place::Argument
                });
                out.push_str(word);
            } else if known {
                out.push_str(&word.replacen(bare, MASK, 1));
            } else {
                out.push_str(word);
            }
            at += word.len();
        }
    }
    out
}

/// A flag naming a secret, its value in the next word (`--password`).
fn is_secret_flag(word: &str) -> bool {
    let word = word.trim_matches(wraps);
    let name = word.trim_start_matches(['-', '/']);
    word.len() != name.len() && !name.contains(['=', ':']) && is_secret_name(name)
}

/// `Bearer abc`, `Basic abc`.
fn is_scheme(word: &str) -> bool {
    word.eq_ignore_ascii_case("bearer") || word.eq_ignore_ascii_case("basic")
}

/// Where the user and password of `scheme://user:pass@host` start and end.
fn url_credentials(word: &str) -> Option<(usize, usize)> {
    word.match_indices("://").find_map(|(at, _)| {
        let start = at + 3;
        let rest = &word[start..];
        let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
        authority.rfind('@').map(|end| (start, start + end))
    })
}

/// Where the value of the first named secret in one word starts.
fn named_secret(word: &str) -> Option<(usize, Place)> {
    let part = word
        .match_indices('=')
        .find_map(|(at, _)| assigned(word, at));
    match (part, colon_flag(word)) {
        (Some(a), Some(b)) => Some(if a.0 < b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// The place of a flag's value, from the text before the flag.
fn flag_place(lead: &str) -> Place {
    if lead.trim_end_matches(escapes).ends_with(is_quote) {
        Place::QuotedArgument
    } else {
        Place::Argument
    }
}

/// `name=value` with a secret name, also inside query strings; `at` is the
/// place of its `=`.
fn assigned(word: &str, at: usize) -> Option<(usize, Place)> {
    let name = &word[word[..at].trim_end_matches(name_char).len()..at];
    if !is_secret_name(name.trim_start_matches('-')) {
        return None;
    }
    let before = &word[..at - name.len()];
    let lead = before.trim_end_matches('/');
    let flag = name.starts_with('-') || lead.len() < before.len();
    let alone = lead.trim_matches(wraps).is_empty();
    let place = match flag_place(lead) {
        Place::Argument if !(flag && alone) => {
            if word.starts_with('"') {
                Place::QuotedPart
            } else {
                Place::Part
            }
        }
        // `"Server=x"` may hold more parts, `x'Password=a b'` is unclear.
        Place::QuotedArgument if !flag && lead.ends_with('"') => Place::QuotedPart,
        place => place,
    };
    Some((at + 1, place))
}

/// `/password:hunter2`, `--password:hunter2`, `-pwd:s3cret`, also in quotes.
fn colon_flag(word: &str) -> Option<(usize, Place)> {
    let lead = word.len() - word.trim_start_matches(wraps).len();
    let lead = word[..lead].rfind(is_quote).map_or(0, |last| last + 1);
    let (name, value) = word[lead..].split_once(':')?;
    let flag = name.trim_start_matches(['/', '-']);
    (flag.len() < name.len() && !value.is_empty() && is_secret_name(flag))
        .then(|| (word.len() - value.len(), flag_place(&word[..lead])))
}

/// Well-known tokens inside a word (`--pat=ghp_…`, `https://host/ghp_…`).
fn hide_known_tokens(text: &str) -> String {
    let token_char = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut before = None;
    for (at, c) in text.char_indices() {
        let starts = !before.is_some_and(|b: char| b.is_ascii_alphanumeric());
        before = Some(c);
        if at < copied || !starts {
            continue;
        }
        let rest = &text[at..];
        let Some(prefix) = TOKEN_PREFIXES.iter().find(|p| rest.starts_with(**p)) else {
            continue;
        };
        let secret = &rest[prefix.len()..];
        let len = secret.find(|c| !token_char(c)).unwrap_or(secret.len());
        // `npm_config_registry` is a name, not a token.
        if len >= 12 && secret[..len].bytes().any(|b| b.is_ascii_digit()) {
            out.push_str(&text[copied..at]);
            out.push_str(MASK);
            copied = at + prefix.len() + len;
        }
    }
    out.push_str(&text[copied..]);
    out
}

/// A well-known key or token, a JWT, or a long opaque string.
fn looks_like_token(s: &str) -> bool {
    let s = s.trim_end_matches([',', ';', ')']);
    if TOKEN_PREFIXES
        .iter()
        .any(|p| s.starts_with(p) && s.len() >= p.len() + 12)
    {
        return true;
    }
    let upper_alnum = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    };
    if (s.starts_with("AKIA") || s.starts_with("ASIA")) && s.len() == 20 && upper_alnum(s) {
        return true;
    }
    if s.starts_with("AIza") && s.len() >= 35 {
        return true;
    }
    if s.starts_with("eyJ") && s.matches('.').count() == 2 && s.len() >= 30 {
        return true;
    }
    // Long opaque blobs: letters and digits mixed, no path or name shape.
    s.len() >= 40
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_alphabetic())
        && !s.starts_with('-')
        && !s.starts_with('/')
        && !is_guid(s)
}

fn is_guid(s: &str) -> bool {
    let parts: Vec<&str> = s.trim_matches(['{', '}']).split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// `…\Users\<name>\…` (or `/Users/<name>/…`) with the account folder hidden
/// (not Public / Default).
fn user_profile_paths(text: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let norm = lower.replace('/', "\\");
    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    let mut from = 0;
    while let Some(found) = norm[from..].find("\\users\\") {
        let start = from + found + "\\users\\".len();
        let next_sep = norm[start..].find('\\').map(|e| start + e);
        let next_delim = norm[start..]
            .find(['"', '\'', '\n', '\r', ':', '|', '<', '>', '*', '?'])
            .map(|e| start + e);
        let end = match (next_sep, next_delim) {
            (Some(s), Some(d)) => s.min(d),
            (Some(s), None) => s,
            (None, Some(d)) => d,
            (None, None) => norm.len(),
        };
        let raw_name = &norm[start..end];
        // `C:\Users\joe /quiet`: the separator belongs to the next word.
        let whole = next_sep == Some(end) && !raw_name.ends_with(char::is_whitespace);
        let name = if whole {
            raw_name
        } else {
            raw_name.split_whitespace().next().unwrap_or("")
        };
        let keep = name.is_empty()
            || matches!(
                name,
                "public" | "default" | "all users" | "default user" | "<user>"
            );
        if !keep {
            let replace_end = if whole { end } else { start + name.len() };
            out.push_str(&text[copied..start]);
            out.push_str("<user>");
            copied = replace_end;
            from = replace_end.max(start);
        } else {
            from = end.max(start);
        }
    }
    out.push_str(&text[copied..]);
    out
}

fn replace_ignore_case(text: &str, needle: &str, with: &str) -> String {
    let needle_lower = needle.to_lowercase();
    if needle_lower.is_empty() {
        return text.to_owned();
    }
    let mut lower = String::with_capacity(text.len());
    let mut map: Vec<(usize, usize)> = Vec::with_capacity(text.len() + 1);
    for (orig_pos, ch) in text.char_indices() {
        map.push((lower.len(), orig_pos));
        for lc in ch.to_lowercase() {
            lower.push(lc);
        }
    }
    map.push((lower.len(), text.len()));

    let mut out = String::with_capacity(text.len());
    let mut copied = 0;
    for (l_start, _) in lower.match_indices(&needle_lower) {
        let l_end = l_start + needle_lower.len();
        let (Ok(i_start), Ok(i_end)) = (
            map.binary_search_by_key(&l_start, |&(l, _)| l),
            map.binary_search_by_key(&l_end, |&(l, _)| l),
        ) else {
            continue;
        };
        let orig_start = map[i_start].1;
        let orig_end = map[i_end].1;
        if orig_start < copied {
            continue;
        }
        out.push_str(&text[copied..orig_start]);
        out.push_str(with);
        copied = orig_end;
    }
    out.push_str(&text[copied..]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(text: &str) -> String {
        Redactor {
            user_name: Some("ersin".into()),
        }
        .redact(text)
    }

    #[test]
    fn masks_secret_assignments_and_flags() {
        assert_eq!(
            r("app.exe --password=hunter2 --port=80"),
            "app.exe --password=[redacted] --port=80"
        );
        assert_eq!(
            r("app.exe --api-key abc123 -v"),
            "app.exe --api-key [redacted] -v"
        );
        assert_eq!(r("tool /pwd:s3cret /quiet"), "tool /pwd:[redacted] /quiet");
        assert_eq!(r("x \"--token=abc def\" -v"), "x \"--token=[redacted]\" -v");
        assert_eq!(
            r("curl -H Authorization: Bearer abc.def.ghi"),
            "curl -H Authorization: Bearer [redacted]"
        );
        // A flag followed by another flag has no value to hide.
        assert_eq!(r("svc --password --verbose"), "svc --password --verbose");
    }

    #[test]
    fn masks_quoted_assignment_values() {
        assert_eq!(
            r("app.exe --password=\"hunter2\" --port=80"),
            "app.exe --password=\"[redacted]\" --port=80"
        );
        assert_eq!(
            r("db Server=x;Password='p;4ss';Database=d"),
            "db Server=x;Password='[redacted]';Database=d"
        );
        assert_eq!(r("app --token=\"\" -v"), "app --token=\"\" -v");
    }

    #[test]
    fn masks_url_credentials_and_query_secrets() {
        assert_eq!(
            r("git fetch https://bob:pa55@example.com/repo.git"),
            "git fetch https://[redacted]@example.com/repo.git"
        );
        assert_eq!(
            r("open https://h.example/cb?code=1&access_token=xyz&state=2"),
            "open https://h.example/cb?code=1&access_token=[redacted]&state=2"
        );
        assert_eq!(
            r("db Server=x;User Id=sa;Password=p4ss;Database=d"),
            "db Server=x;User Id=sa;Password=[redacted];Database=d"
        );
    }

    #[test]
    fn masks_well_known_tokens_and_long_blobs() {
        let key = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz";
        assert_eq!(r(&format!("run {key}")), "run [redacted]");
        assert_eq!(r("AKIAIOSFODNN7EXAMPLE"), "[redacted]");
        assert_eq!(r("ghp_abcdefghijklmnopqrstuvwxyz0123456789"), "[redacted]");
        let blob = "Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5MGFiY2RlZmdoaWprbG1ub3A=";
        assert_eq!(r(&format!("x {blob}")), "x [redacted]");
        // GUIDs, paths and ordinary flags stay readable.
        let guid = "{8A7B1C2D-1111-2222-3333-444455556666}";
        assert_eq!(r(guid), guid);
        let chrome = r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --field-trial-handle=1234,i,5678"#;
        assert_eq!(r(chrome), chrome);
        assert_eq!(
            r("svchost.exe -k netsvcs -p -s Schedule"),
            "svchost.exe -k netsvcs -p -s Schedule"
        );
    }

    #[test]
    fn hides_the_account_name() {
        assert_eq!(
            r(r"C:\Users\Ersin\AppData\Local\app.exe"),
            r"C:\Users\<user>\AppData\Local\app.exe"
        );
        assert_eq!(
            r(r"C:\Users\someone\x.exe and C:\Users\Public\y.exe"),
            r"C:\Users\<user>\x.exe and C:\Users\Public\y.exe"
        );
        assert_eq!(r(r"user: DESKTOP\ERSIN"), r"user: DESKTOP\<user>");
        // Short names are not replaced everywhere (too many false hits).
        let short = Redactor {
            user_name: Some("al".into()),
        };
        assert_eq!(short.redact("alpha"), "alpha");
    }

    #[test]
    fn keeps_whitespace_and_lines() {
        let text = "line one\n  indented --secret=x\n\nend";
        assert_eq!(r(text), "line one\n  indented --secret=[redacted]\n\nend");
    }

    #[test]
    fn hides_the_account_name_when_unicode_changes_byte_length() {
        assert_eq!(
            r(r"user: DESKTOP\ERSIN running İstanbul"),
            r"user: DESKTOP\<user> running İstanbul"
        );
        assert_eq!(r("K ERSIN ẞ ersin"), "K <user> ẞ <user>");
    }

    #[test]
    fn hides_quoted_secrets_with_spaces_colon_flags_and_profile_paths() {
        assert_eq!(
            r("app.exe --password=\"my secret\" --port=80"),
            "app.exe --password=\"[redacted]\" --port=80"
        );
        assert_eq!(
            r("tool \"/password:hunter2\""),
            "tool \"/password:[redacted]\""
        );
        assert_eq!(
            r("tool --password:hunter2 --quiet"),
            "tool --password:[redacted] --quiet"
        );
        assert_eq!(r("tool -pwd:s3cret"), "tool -pwd:[redacted]");
        assert_eq!(
            r(r"C:\Users\John Doe\AppData\app.exe"),
            r"C:\Users\<user>\AppData\app.exe"
        );
        assert_eq!(r("C:/Users/someone/app.exe"), "C:/Users/<user>/app.exe");
        assert_eq!(r(r"dir C:\Users\someone"), r"dir C:\Users\<user>");
        assert_eq!(
            r("tool --password \"my secret\" --quiet"),
            "tool --password \"[redacted]\" --quiet"
        );
        // An unclosed quote hides the rest of its line only.
        assert_eq!(
            r("a.exe --password=\"my sec\nb.exe --port=80"),
            "a.exe --password=\"[redacted]\nb.exe --port=80"
        );
        assert_eq!(
            r(r"copy C:\Users\someone D:\backup"),
            r"copy C:\Users\<user> D:\backup"
        );
        assert_eq!(
            r(r"run C:\Users\someone /quiet"),
            r"run C:\Users\<user> /quiet"
        );
    }

    #[test]
    fn masks_every_word_of_a_quoted_value() {
        for (text, masked) in [
            (
                r#"t /password:"my long secret" /quiet"#,
                r#"t /password:"[redacted]" /quiet"#,
            ),
            (
                r#"t "/password:my long secret" /quiet"#,
                r#"t "/password:[redacted]" /quiet"#,
            ),
            (
                r#"t -c="Server=x;Password=my secret" -v"#,
                r#"t -c="Server=x;Password=[redacted]" -v"#,
            ),
            (r#"t /pwd:"one" /quiet"#, r#"t /pwd:"[redacted]" /quiet"#),
            (r#"t "/pwd:one" /quiet"#, r#"t "/pwd:[redacted]" /quiet"#),
            (r#"t "--token=one" -v"#, r#"t "--token=[redacted]" -v"#),
            // Left open: up to the end of the line.
            ("t /pwd:\"one two\nnext", "t /pwd:\"[redacted]\nnext"),
        ] {
            assert_eq!(r(text), masked);
        }
    }

    #[test]
    fn follows_quotes_across_words() {
        for (text, masked) in [
            // The quote was opened words before the secret.
            (
                r#"t "Server=x;User Id=sa;Password=my secret" -v"#,
                r#"t "Server=x;User Id=sa;Password=[redacted]" -v"#,
            ),
            // Only the enclosing quote ends a quoted flag.
            (r#"t "--token=a;b'c d" -v"#, r#"t "--token=[redacted]" -v"#),
            (
                r#"t "Password=it's my;Database=d" -v"#,
                r#"t "Password=[redacted]"#,
            ),
            // Escaped quotes, and quotes opened inside the value.
            (
                r#"t /password:"ab\"cd ef" -v"#,
                r#"t /password:"[redacted]"#,
            ),
            (
                r#"t --password="ab\"cd ef" -v"#,
                r#"t --password="[redacted]"#,
            ),
            (
                r#"t --password "ab\"cd ef" -v"#,
                r#"t --password "[redacted]"#,
            ),
            (
                r#"t /password:my" secret" -v"#,
                r#"t /password:[redacted]" -v"#,
            ),
            (
                r#"t --password=my" secret" -v"#,
                r#"t --password=[redacted]" -v"#,
            ),
            // A second secret right after the closing quote.
            (
                "t Password='my one';Token=two -v",
                "t Password='[redacted]';Token=[redacted] -v",
            ),
            // A command inside quotes keeps its other arguments.
            (
                r#"cmd /c "t --password=abc /pwd:abc --port=80" -v"#,
                r#"cmd /c "t --password=[redacted] /pwd:[redacted] --port=80" -v"#,
            ),
            // An apostrophe in a word opens nothing, and lines are separate.
            (
                "O'Brien Password=abc --port=80",
                "O'Brien Password=[redacted] --port=80",
            ),
            ("a \"b\nPassword=x y", "a \"b\nPassword=[redacted] y"),
        ] {
            assert_eq!(r(text), masked, "{text}");
        }
    }

    /// Where programs disagree about the quotes, the rest of the line goes too.
    #[test]
    fn hides_secrets_in_nested_and_unclear_quotes() {
        for (text, masked) in [
            // A quote right after the name opens the value inside quotes too.
            (
                r#"cmd /c "t --password="hunter2"" -v"#,
                r#"cmd /c "t --password="[redacted]"#,
            ),
            (
                r#"cmd /c "t --password="my secret" -v""#,
                r#"cmd /c "t --password="[redacted]"#,
            ),
            (
                r#"cmd /c ""C:\a b\x.exe" --password="hunter2"""#,
                r#"cmd /c ""C:\a b\x.exe" --password="[redacted]"#,
            ),
            // A folder's last backslash looks like an escaped quote.
            (
                r#""C:\dir\" --password="hunter2" -v"#,
                r#""C:\dir\" --password="[redacted]"#,
            ),
            (
                r#""C:\dir\" "--password=my secret" -v"#,
                r#""C:\dir\" "--password=[redacted]"#,
            ),
            (
                r#""C:\dir\" "/password:my secret" -v"#,
                r#""C:\dir\" "/password:[redacted]"#,
            ),
            // A stray apostrophe.
            (
                r#"'x "--password=my secret" -v"#,
                r#"'x "--password=[redacted]"#,
            ),
            (
                r#"'x "/password:my secret" -v"#,
                r#"'x "/password:[redacted]"#,
            ),
            (
                r#"cmd /c "t \"--password=my secret\" -v""#,
                r#"cmd /c "t \"--password=[redacted]"#,
            ),
            (
                r#"cmd /c "t \"/password:my secret\" -v""#,
                r#"cmd /c "t \"/password:[redacted]"#,
            ),
            (
                r#"cmd /c "t \"--password\" \"my secret\" -v""#,
                r#"cmd /c "t \"--password\" [redacted]"#,
            ),
            // An empty pair of quotes before the flag.
            (
                r#"t ""--password=my" secret" -v"#,
                r#"t ""--password=[redacted]"#,
            ),
            // Escaped quotes around the value.
            (
                r#"cmd /c "t --password=\"my secret\" -v""#,
                r#"cmd /c "t --password=[redacted]"#,
            ),
            (
                r#"cmd /c "t /password:\"my secret\" -v""#,
                r#"cmd /c "t /password:[redacted]"#,
            ),
            (
                r#"cmd /c "t --password \"my secret\" -v""#,
                r#"cmd /c "t --password [redacted]"#,
            ),
            (
                r#"cmd /c "t --password=\"my secret" -v"#,
                r#"cmd /c "t --password=[redacted]"#,
            ),
        ] {
            assert_eq!(r(text), masked, "{text}");
        }
    }

    /// Every reading of a quoted value stays hidden: each `S1`…`S3` belongs to
    /// the secret for at least one of the programs that read command lines.
    #[test]
    fn never_shows_a_part_of_a_quoted_secret() {
        let values = [
            "S1",
            r#""S1 S2""#,
            "'S1 S2'",
            r#"" S1 S2 ""#,
            r#""S1""S2 S3""#,
            r#""S1"" S2""#,
            r#""S1""S2" S3""#,
            r#""S1""" S2""#,
            r#""S1"""S2" S3""#,
            r#""""S1 S2""""#,
            r#""S1\"S2 S3""#,
            r#""S1\"S2" S3""#,
            r#"\"S1" S2""#,
            r#""S1 S2\\""#,
            r#"S1" S2""#,
            r#"S1"S2 S3""#,
            r#""S1"S2"#,
            r#""S1 S2"S3"#,
            r#""S1"S2" S3""#,
            r#""S1'S2 S3""#,
            "'S1''S2 S3'",
            r#"'S1"a' S2""#,
            r#""S1;S2 S3""#,
        ];
        let forms = [
            "--password=V",
            "--password V",
            "/password:V",
            "Password=V",
            "Server=x;Password=V",
            r#""--password" V"#,
            // An apostrophe in the word, an empty value and an escape.
            "x'--password=S1 S2'",
            "x'Password=S1 S2'",
            r#""/password:" S1"#,
            r#""Password=" S1"#,
            r#""\--password=S1 S2""#,
        ];
        // The quote stands before the name.
        let quoted_values = [
            "S1 S2",
            "S1;S2 S3",
            "Bearer S1 S2",
            "S1'S2 S3",
            r#"S1""S2 S3"#,
            r#"S1\"S2 S3"#,
            r#"S1"S2"#,
            r#"S1"S2" S3"#,
            r#"S1"""S2" S3"#,
        ];
        let quoted_forms = [
            r#""--password=V""#,
            r#""/password:V""#,
            r#""Password=V""#,
            r#""--password V""#,
        ];
        let commands = [
            "t A",
            r#""C:\a b\t.exe" A"#,
            r#""C:\dir\" A"#,
            "'x A",
            "O'Brien A",
            r#"t "" A"#,
            r#"cmd /c "t A""#,
            r#"cmd /c ""C:\a b\t.exe" A""#,
            "sh -c 't A'",
        ];
        let arguments = forms
            .iter()
            .flat_map(|f| values.iter().map(move |v| f.replace('V', v)))
            .chain(
                quoted_forms
                    .iter()
                    .flat_map(|f| quoted_values.iter().map(move |v| f.replace('V', v))),
            );
        for argument in arguments {
            for command in commands {
                for tail in ["", " --port=80", r#" "other arg""#] {
                    let inner = format!("{argument}{tail}");
                    for text in [
                        command.replace('A', &argument) + tail,
                        command.replace('A', &inner),
                        command.replace('A', &inner.replace('"', "\\\"")),
                        command.replace('A', &inner.replace('"', "^\"")),
                        command.replace('A', &inner.replace('"', "`\"")),
                    ] {
                        let masked = r(&text);
                        assert!(
                            !["S1", "S2", "S3"].iter().any(|s| masked.contains(s)),
                            "{text} => {masked}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn hides_a_known_token_next_to_other_secrets() {
        let key = "ghp_abcdefghijklmnopqrstuvwxyz0123456789";
        for text in [
            format!("t {key},https://user:pass@host/x -v"),
            format!("t {key}&token=abc -v"),
            format!("t https://user:pass@host/{key} -v"),
            format!("t token=abc&x={key} -v"),
            format!("t ^\"{key}^\" -v"),
            format!("t --pat={key} -v"),
            format!("t --header=X:{key};b"),
        ] {
            let masked = r(&text);
            assert!(
                !masked.contains("ghp_") && !masked.contains("pass") && !masked.contains("abc"),
                "{text} => {masked}"
            );
        }
    }

    #[test]
    fn keeps_names_that_only_start_like_a_token() {
        for text in [
            "t --npm_config_registry=https://h.example/ -v",
            r"C:\tools\sk-toolkit-helper\t.exe",
            r"C:\disk-1234567890123\t.exe",
        ] {
            assert_eq!(r(text), text);
        }
    }

    /// Clear quotes hide the value only.
    #[test]
    fn keeps_what_follows_a_clearly_quoted_secret() {
        for argument in [
            "--password=S1",
            r#"--password="S1 S2""#,
            r#"--password "S1 S2""#,
            r#""--password=S1 S2""#,
            r#""/password:S1 S2""#,
            r#""Server=x;Password=S1 S2""#,
            "Password='S1 S2'",
        ] {
            for command in ["t", r#""C:\a b\t.exe""#, r#"t "" -x"#, "t 'a b'"] {
                let masked = r(&format!(r#"{command} {argument} --port=80 "other arg""#));
                assert!(
                    masked.ends_with(r#" --port=80 "other arg""#) && !masked.contains("S1"),
                    "{masked}"
                );
            }
        }
    }

    #[test]
    fn hides_the_word_after_an_authorization_scheme() {
        for text in [
            "t --auth Bearer S1 -v",
            "t Authorization=Bearer S1 -v",
            "t --token Basic S1 -v",
        ] {
            let masked = r(text);
            assert!(
                !masked.contains("S1") && masked.ends_with(" -v"),
                "{masked}"
            );
        }
        // A separator may belong to the password.
        assert_eq!(r("t --password=ab;S2,S3 -v"), "t --password=[redacted] -v");
        assert_eq!(
            r("db Password=ab;S2;Database=d"),
            "db Password=[redacted];Database=d"
        );
    }
}
