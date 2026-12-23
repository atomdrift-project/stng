//! Static recovery of pages written through a rotating substitution alphabet.
//!
//! The packer replaces each character of a page through two alphabets, and
//! moves the first alphabet on by one place after every call:
//!
//! ```js
//! function d(s){l=s.length;w='';
//!   while(l--)o=a.indexOf(s.charAt(l)),w=(o==-1?s.charAt(l):b.charAt(o))+w;
//!   a=a.substring(1)+a.charAt(0);document.write(w)}
//! d("...");d("...");
//! ```
//!
//! Nothing is executed. The alphabets and the call arguments must be string
//! literals, and every step of the function must name the same variables.
use super::DeobfuscationResult;
use super::decode_chain::MAX_DECODED_SIZE;
use super::javascript_permutation::{body_end, unquote};
use crate::script::detect::ScriptLanguage;
use regex::Regex;
use std::{collections::HashMap, sync::LazyLock};

/// Longest function body read; the packer's is under 400 bytes with junk.
const MAX_BODY: usize = 4096;
/// Most calls one decoder function is followed through.
const MAX_CALLS: usize = 4096;

/// `function name(arg){`.
static FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"function\s+([A-Za-z_$][\w$]*)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{")
        .unwrap_or_else(crate::invalid_pattern)
});
/// `o=a.indexOf(s.charAt(l))`: position, first alphabet, argument, index.
static LOOKUP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"([\w$]+)=([\w$]+)\.indexOf\(([\w$]+)\.charAt\(([\w$]+)\)\)")
        .unwrap_or_else(crate::invalid_pattern)
});
/// `w=(o==-1?s.charAt(l):b.charAt(o))+w`: output, position, argument, index,
/// second alphabet, position, output.
static SUBSTITUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"([\w$]+)=\(([\w$]+)==-1\?([\w$]+)\.charAt\(([\w$]+)\):([\w$]+)\.charAt\(([\w$]+)\)\)\+([\w$]+)",
    )
    .unwrap_or_else(crate::invalid_pattern)
});
/// `name = "literal"` or `name("literal")`.
static LITERAL_USE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"([A-Za-z_$][\w$]*)\s*(=|\()\s*("(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*')\s*(\))?"#,
    )
    .unwrap_or_else(crate::invalid_pattern)
});
/// A string literal standing alone as a statement or comma operand.
static JUNK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(^|[,;{}])(?:"(?:[^"\\]|\\[\s\S])*"|'(?:[^'\\]|\\[\s\S])*')([,;}]|$)"#)
        .unwrap_or_else(crate::invalid_pattern)
});

/// The names a rotating decoder's body reads.
struct Decoder {
    from: String,
    to: String,
}

/// The decoder `body` implements for the parameter `arg`, if every step of
/// the recipe is present and names the same variables.
fn decoder(body: &str, arg: &str) -> Option<Decoder> {
    let mut code: String = body.split_whitespace().collect();
    // The packer scatters unused strings between the steps.
    for _ in 0..64 {
        let next = JUNK.replacen(&code, 1, "$1").into_owned();
        if next == code {
            break;
        }
        code = next;
    }
    let lookup = LOOKUP.captures(&code)?;
    let pick = SUBSTITUTE.captures(&code)?;
    let (position, from, index) = (&lookup[1], &lookup[2], &lookup[4]);
    let (output, to) = (&pick[1], &pick[5]);
    let bound = &lookup[3] == arg
        && &pick[3] == arg
        && &pick[4] == index
        && &pick[2] == position
        && &pick[6] == position
        && &pick[7] == output
        && from != to
        && code.contains(&format!("while({index}--)"))
        && code.contains(&format!("{index}={arg}.length"))
        && code.contains(&format!("{from}={from}.substring(1)+{from}.charAt(0)"))
        && code.contains(&format!("document.write({output})"));
    bound.then(|| Decoder {
        from: from.to_owned(),
        to: to.to_owned(),
    })
}

/// Pages rebuilt from every rotating-alphabet decoder in `source`.
pub(super) fn extract(source: &str) -> Vec<DeobfuscationResult> {
    if source.len() > MAX_DECODED_SIZE
        || !source.contains(".substring(")
        || !source.contains(".indexOf(")
        || !source.contains("document")
    {
        return Vec::new();
    }
    let mut results = Vec::new();
    for function in FUNCTION.captures_iter(source).take(64) {
        let (Some(whole), Some(name), Some(arg)) =
            (function.get(0), function.get(1), function.get(2))
        else {
            continue;
        };
        let Some(end) = body_end(source, whole.end()).filter(|end| end - whole.end() <= MAX_BODY)
        else {
            continue;
        };
        let Some(decoder) = source
            .get(whole.end()..end)
            .and_then(|body| decoder(body, arg.as_str()))
        else {
            continue;
        };
        if let Some((offset, decoded)) = replay(source, name.as_str(), &decoder) {
            results.push(DeobfuscationResult {
                decoded,
                offset,
                chain_description: "javascript:rotating-substitution".to_owned(),
                language: ScriptLanguage::Html,
            });
        }
    }
    results
}

/// What the calls to `name` write, in order, and where the first one starts.
fn replay(source: &str, name: &str, decoder: &Decoder) -> Option<(usize, String)> {
    let (mut from, mut to) = (None::<Vec<char>>, None::<Vec<char>>);
    let mut calls = Vec::new();
    for found in LITERAL_USE.captures_iter(source) {
        let (word, literal) = (&found[1], &found[3]);
        let call = &found[2] == "(";
        if call && word == name && found.get(4).is_some() && calls.len() < MAX_CALLS {
            calls.push((found.get(0)?.start(), unquote(literal)?));
        } else if !call && word == decoder.from {
            // A second assignment would leave the starting alphabet unknown.
            if from.replace(unquote(literal)?.chars().collect()).is_some() {
                return None;
            }
        } else if !call
            && word == decoder.to
            && to.replace(unquote(literal)?.chars().collect()).is_some()
        {
            return None;
        }
    }
    let (from, to) = (from?, to?);
    if from.is_empty() || from.len() != to.len() {
        return None;
    }
    // `indexOf` finds the first occurrence, so a repeated character decides
    // by its place in the turned alphabet, not in the original one.
    let mut places: HashMap<char, Vec<usize>> = HashMap::new();
    for (place, &c) in from.iter().enumerate() {
        places.entry(c).or_default().push(place);
    }
    let mut decoded = String::new();
    for (turn, (_, text)) in calls.iter().enumerate() {
        if decoded.len().checked_add(text.len())? > MAX_DECODED_SIZE {
            return None;
        }
        let turn = turn % from.len();
        for c in text.chars() {
            let place = places.get(&c).and_then(|places| {
                places
                    .iter()
                    .map(|place| (place + from.len() - turn) % from.len())
                    .min()
            });
            decoded.push(place.and_then(|place| to.get(place)).copied().unwrap_or(c));
        }
    }
    let offset = calls.first()?.0;
    (!decoded.trim().is_empty()).then_some((offset, decoded))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ALPHABET: &str = "abcdefghijklmnopqrstuvwxyz<>/ ";
    const SHUFFLED: &str = "qwertyuiopasdfghjklzxcvbnm/ <>";

    /// `parts` as the packer writes them, one call per part.
    fn page(parts: &[&str], body: &str) -> String {
        let mut from: Vec<char> = ALPHABET.chars().collect();
        let to: Vec<char> = SHUFFLED.chars().collect();
        let mut calls = String::new();
        for part in parts {
            let text: String = part
                .chars()
                .map(|c| to.iter().position(|&t| t == c).map_or(c, |i| from[i]))
                .collect();
            calls.push_str(&format!("d(\"{text}\");"));
            from.rotate_left(1);
        }
        format!(
            "<html><script>a='{ALPHABET}',b='{SHUFFLED}';function d(s){{{body}}};{calls}</script></html>"
        )
    }

    const BODY: &str = "l=s.length;w='';while(l--)o=a.indexOf(s.charAt(l)),w=(o==-1?s.charAt(l):b.charAt(o))+w;a=a.substring(1)+a.charAt(0),document.write(w);";

    #[test]
    fn replays_every_call_with_the_turned_alphabet() {
        let parts = ["<script>first", " second </", "script>"];
        let found = extract(&page(&parts, BODY));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].decoded, parts.concat());
        assert_eq!(found[0].language, ScriptLanguage::Html);
        // Turning through the whole alphabet returns to the first place.
        let many = vec!["same text"; ALPHABET.chars().count() + 2];
        assert_eq!(extract(&page(&many, BODY))[0].decoded, many.concat());
    }

    #[test]
    fn ignores_unused_strings_between_the_steps() {
        let junk = BODY
            .replacen("l=s.length", "\"\\;1wO\",l=s.length", 1)
            .replacen("w='';", "'\\)\\,oP',w='';", 1)
            .replacen("while(l--)", "while(l--)\"\\;ww\",", 1);
        assert_eq!(extract(&page(&["<b>text"], &junk))[0].decoded, "<b>text");
    }

    #[test]
    fn requires_the_whole_recipe_on_the_same_names() {
        for body in [
            BODY.replace("a=a.substring(1)+a.charAt(0),", ""),
            BODY.replace("document.write(w)", "document.write(s)"),
            BODY.replace(":b.charAt(o)", ":b.charAt(l)"),
            BODY.replace("while(l--)", "while(k--)"),
        ] {
            assert!(extract(&page(&["<b>text"], &body)).is_empty(), "{body}");
        }
        // An alphabet assigned twice, or of another length, is not known.
        let page = page(&["<b>text"], BODY);
        assert!(extract(&page.replacen("<script>", "<script>a='xyz';", 1)).is_empty());
        assert!(extract(&page.replacen("b='qw", "b='", 1)).is_empty());
    }
}
