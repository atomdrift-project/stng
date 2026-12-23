//! Script deobfuscation.
//!
//! Detects and decodes obfuscated payloads in Python, JavaScript, PHP,
//! PowerShell, batch and VBScript: the patterns of malicious PyPI and npm
//! packages, PHP webshells, and PowerShell, batch and VBScript droppers.

mod batch;
pub(crate) mod decode_chain;
mod detect;
mod javascript;
mod javascript_permutation;
mod javascript_rotating;
mod php;
mod powershell;
mod python;
mod vbs_paired_array;
mod vbscript;

pub use batch::expand_batch_variables;
pub use detect::{ScriptLanguage, detect_script_language};

/// Result of successfully deobfuscating a script payload.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeobfuscationResult {
    /// The decoded payload text
    pub decoded: String,
    /// Byte offset in the source where the obfuscated blob was found. A
    /// payload decoded from inside another payload is reported at the
    /// outermost blob.
    pub offset: usize,
    /// Human-readable description of the decode chain, e.g. "python:base64+zlib+xor(0x86)"
    pub chain_description: String,
    /// Source language
    pub language: ScriptLanguage,
}

impl DeobfuscationResult {
    /// `decoded`, recovered from the blob at `offset` by `chain_description`.
    #[must_use]
    pub fn new(
        decoded: String,
        offset: usize,
        chain_description: String,
        language: ScriptLanguage,
    ) -> Self {
        Self {
            decoded,
            offset,
            chain_description,
            language,
        }
    }
}

/// Attempt to deobfuscate a script file.
///
/// Detects the scripting language, then runs language-specific pattern matchers
/// to find and decode obfuscated payloads. Returns decoded payloads (if any)
/// along with the detected language.
///
/// For nested obfuscation (decoded payload is itself obfuscated), re-runs
/// detection up to `MAX_DECODE_DEPTH` times.
#[must_use]
pub fn deobfuscate_script(data: &[u8]) -> Vec<DeobfuscationResult> {
    decode_chain::with_expansion_budget(|| deobfuscate(data))
}

/// Recovery shared by multiple consumers of one immutable input.
pub struct ScriptAnalysis<'a> {
    data: &'a [u8],
    results: std::sync::OnceLock<Vec<DeobfuscationResult>>,
}

impl<'a> ScriptAnalysis<'a> {
    /// Associate recovery results with this input for its lifetime.
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            results: std::sync::OnceLock::new(),
        }
    }

    /// The original input. A transformed byte view must recover separately.
    #[must_use]
    pub const fn input(&self) -> &'a [u8] {
        self.data
    }

    /// Recover decoded script fragments on first use and share them across callers.
    #[must_use]
    pub fn results(&self) -> &[DeobfuscationResult] {
        self.results.get_or_init(|| deobfuscate_script(self.data))
    }
}

fn deobfuscate(data: &[u8]) -> Vec<DeobfuscationResult> {
    let vbe_results: Vec<_> = vbscript::decode_blocks(data)
        .into_iter()
        .map(|(offset, decoded)| DeobfuscationResult {
            decoded,
            offset,
            chain_description: "vbscript-encode".to_string(),
            language: ScriptLanguage::VbScript,
        })
        .collect();
    let Ok(text) = std::str::from_utf8(data) else {
        return vbe_results;
    };

    let mut all_results = Vec::new();
    if let Some(decoded) = vbs_paired_array::decode(text) {
        all_results.push(DeobfuscationResult {
            decoded,
            offset: 0,
            chain_description: "vbscript:paired-array-character-recipe".to_owned(),
            language: ScriptLanguage::VbScript,
        });
    }
    let mut current_text = text.to_string();
    // Where in `data` the blob decoding to `current_text` sits, once it is a
    // decoded payload. Offsets of nested results are offsets into that
    // payload, not the file, so they are reported at the blob instead.
    let mut origin = None;

    // VBScript.Encode blocks are self-identifying and can occur inside ASP or
    // HTML, so decode them before language detection. The output is inert text.
    all_results.extend(vbe_results);

    for depth in 0..decode_chain::MAX_DECODE_DEPTH {
        let Some(language) = detect::detect_script_language(current_text.as_bytes()) else {
            // If first iteration found no language, try all extractors
            // (the file might be a script without strong language markers)
            if depth == 0 {
                let mut results = Vec::new();
                results.extend(python::extract_obfuscated_payloads(&current_text));
                results.extend(javascript::extract_obfuscated_payloads(&current_text));
                results.extend(php::extract_obfuscated_payloads(&current_text));
                results.extend(powershell::extract_obfuscated_payloads(&current_text));
                all_results.extend(results);
            }
            break;
        };

        let mut results = match language {
            ScriptLanguage::Python => python::extract_obfuscated_payloads(&current_text),
            ScriptLanguage::JavaScript => javascript::extract_obfuscated_payloads(&current_text),
            ScriptLanguage::Php => php::extract_obfuscated_payloads(&current_text),
            ScriptLanguage::PowerShell => powershell::extract_obfuscated_payloads(&current_text),
            // Not produced by detection, or handled by AST-based unpackers.
            ScriptLanguage::Batch
            | ScriptLanguage::VbScript
            | ScriptLanguage::Lua
            | ScriptLanguage::Html => Vec::new(),
        };

        if results.is_empty() {
            break;
        }
        if let Some(origin) = origin {
            for result in &mut results {
                result.offset = origin;
            }
        }

        // Check if the largest decoded payload is itself obfuscated
        let largest = results
            .iter()
            .max_by_key(|r| r.decoded.len())
            .map(|r| (r.decoded.clone(), r.offset));

        all_results.extend(results);

        if let Some((payload, offset)) = largest
            && payload.len() > 20
        {
            current_text = payload;
            origin = Some(offset);
            continue;
        }
        break;
    }

    all_results
}

/// Decode the first capture of every match of `patterns` in `source`
/// through `steps`, reporting each as `language`. Base64 literals are often
/// line-wrapped, so a chain that starts with base64 sees the capture without
/// its whitespace.
fn decode_captures(
    source: &str,
    patterns: &[&regex::Regex],
    steps: &[decode_chain::DecodeStep],
    language: ScriptLanguage,
) -> Vec<DeobfuscationResult> {
    let squeeze = matches!(steps.first(), Some(decode_chain::DecodeStep::Base64));
    patterns
        .iter()
        .flat_map(|pattern| pattern.captures_iter(source))
        .filter_map(|cap| {
            let blob = cap.get(1)?.as_str();
            let blob = if squeeze {
                std::borrow::Cow::Owned(blob.replace(char::is_whitespace, ""))
            } else {
                std::borrow::Cow::Borrowed(blob)
            };
            let result = decode_chain::apply_chain(blob.as_bytes(), steps)?;
            Some(DeobfuscationResult {
                decoded: result.payload,
                offset: cap.get(0)?.start(),
                chain_description: format!("{language}:{}", result.chain_description),
                language,
            })
        })
        .collect()
}

/// The text a comma-separated list of code points spells, as in
/// `String.fromCharCode(104, 0x69)` or `[char]104`. `0x` entries count only
/// when `hex` is set; anything that is not a code point is skipped.
fn char_codes(list: &str, hex: bool) -> String {
    list.split(',')
        .filter_map(|n| {
            let n = n.trim();
            match n.strip_prefix("0x").or_else(|| n.strip_prefix("0X")) {
                Some(digits) if hex => crate::bytes::hex_number(digits),
                _ => n.parse::<u32>().ok(),
            }
        })
        .filter_map(char::from_u32)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn deobfuscates_python_exec_b64decode() {
        let src = br#"import base64
exec(base64.b64decode("aW1wb3J0IG9z"))
"#;
        let results = deobfuscate_script(src);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].decoded, "import os");
        assert_eq!(results[0].language, ScriptLanguage::Python);
        let analysis = ScriptAnalysis::new(src);
        let opts = crate::ExtractOptions::new(4);
        let strings = crate::extract_strings_with_script_analysis(&analysis, &opts);
        assert_eq!(analysis.results(), results);
        assert_eq!(strings, crate::extract_strings_with_options(src, &opts));
    }

    #[test]
    fn deobfuscates_javascript_eval_atob() {
        let src = br#"const x = 1;
eval(atob("YWxlcnQoMSk="))
"#;
        let results = deobfuscate_script(src);
        assert!(!results.is_empty());
        assert_eq!(results[0].decoded, "alert(1)");
    }

    #[test]
    fn deobfuscates_php_eval_base64() {
        let src = br#"<?php eval(base64_decode("ZWNobyAnaGVsbG8nOw==")); ?>"#;
        let results = deobfuscate_script(src);
        assert!(!results.is_empty());
        assert_eq!(results[0].decoded, "echo 'hello';");
    }

    #[test]
    fn deobfuscates_powershell_encoded_command() {
        // "whoami" as UTF-16LE base64
        let payload = "whoami";
        let utf16: Vec<u8> = payload.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let encoded = base64::engine::general_purpose::STANDARD.encode(&utf16);
        let src = format!("powershell -EncodedCommand {encoded}");
        let results = deobfuscate_script(src.as_bytes());
        assert!(!results.is_empty());
        assert_eq!(results[0].decoded, "whoami");
    }

    #[test]
    fn plain_script_yields_nothing() {
        let src = b"print('hello world')\n";
        let results = deobfuscate_script(src);
        assert!(results.is_empty());
    }

    #[test]
    fn binary_data_yields_nothing() {
        let data = vec![0x7f, b'E', b'L', b'F', 0, 0, 0, 0];
        let results = deobfuscate_script(&data);
        assert!(results.is_empty());
    }

    #[test]
    fn decodes_vbscript_encode_sample() {
        let src = crate::test_fixture("testdata/script/vbscript-encode.asp");
        let results = deobfuscate_script(src);
        let decoded = results
            .iter()
            .find(|r| r.language == ScriptLanguage::VbScript)
            .unwrap();
        assert!(
            decoded
                .decoded
                .contains("ExecuteGlobal request(\"LandGrey\")")
        );
        assert_eq!(decoded.chain_description, "vbscript-encode");
    }

    #[test]
    fn decodes_vbscript_encode_despite_stray_legacy_byte() {
        let mut src = crate::test_fixture("testdata/script/vbscript-encode.asp").to_vec();
        src.push(0xff);
        let results = deobfuscate_script(&src);
        let decoded = results
            .iter()
            .find(|r| r.language == ScriptLanguage::VbScript)
            .unwrap();
        assert!(
            decoded
                .decoded
                .contains("ExecuteGlobal request(\"LandGrey\")")
        );
    }

    #[test]
    fn embedded_lua_example_does_not_hide_javascript_decoder() {
        let source =
            br#"const example="local x=function() end return x";eval(atob("YWxlcnQoMSk="));"#;
        assert_eq!(
            detect::detect_script_language(source),
            Some(detect::ScriptLanguage::JavaScript)
        );
        let decoded = deobfuscate_script(source);
        assert!(decoded.iter().any(|r| r.decoded == "alert(1)"));
    }
}
