mod convert;

use super::SchemaError;
use std::collections::HashMap;
use std::sync::Arc;

pub(crate) struct Positions {
    source: Arc<str>,
    starts: HashMap<String, usize>,
}

impl Positions {
    pub fn position(&self, pointer: &str) -> Option<(usize, usize)> {
        let mut pointer = pointer;
        loop {
            if let Some(&start) = self.starts.get(pointer) {
                return Some(convert::line_column(&self.source, start));
            }
            pointer = &pointer[..pointer.rfind('/')?];
        }
    }
}

#[cfg(test)]
pub(crate) fn emit(value: &serde_json::Value) -> Result<String, String> {
    convert::emit(value)
}

/// A TOML document as JSON text, for `upstreamer convert`. A syntax error names its line and
/// column.
pub fn toml_to_json(text: &str) -> Result<String, String> {
    match convert::parse(text) {
        Ok(converted) => Ok(convert::emit_json(&converted.value)),
        Err(convert::Failure { offset, message }) => Err(match offset {
            Some(at) => {
                let (line, column) = convert::line_column(text, at);
                format!("{message} (line {line}, column {column})")
            }
            None => message,
        }),
    }
}

/// A JSON document as TOML text, for `upstreamer convert`.
pub fn json_to_toml(text: &str) -> Result<String, String> {
    let value: serde_json::Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    convert::emit(&value)
}

pub(crate) fn to_json(bytes: &[u8]) -> Result<(serde_json::Value, Positions), SchemaError> {
    let error = |line, column, message: String| SchemaError {
        pointer: String::new(),
        line,
        column,
        message,
    };
    let text = std::str::from_utf8(bytes).map_err(|e| error(0, 0, format!("not UTF-8: {e}")))?;
    match convert::parse(text) {
        Ok(convert::Converted { value, starts }) => {
            let positions = Positions {
                source: Arc::from(text),
                starts,
            };
            Ok((value, positions))
        }
        Err(convert::Failure { offset, message }) => {
            let (line, column) = offset.map_or((0, 0), |at| convert::line_column(text, at));
            Err(error(line, column, message))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_syntax_error_names_its_line_and_column() {
        let e = to_json(b"version = 1\n[[sites]\n").err().unwrap();
        assert_eq!((e.pointer.as_str(), e.line), ("", 2));
        assert!(e.column > 0, "{}", e.column);
    }

    #[test]
    fn a_missing_key_points_at_its_table() {
        let (_, positions) = to_json(b"version = 1\n[[sites]]\nname = 'a'\n").unwrap();
        assert_eq!(positions.position("/sites/0/hosts"), Some((2, 1)));
        assert_eq!(positions.position("/version"), Some((1, 11)));
        assert_eq!(positions.position("/nope"), None);
    }

    #[test]
    fn a_local_time_is_reported_at_its_position() {
        let e = to_json(b"version = 1\nafter = 2026-12-01\n").err().unwrap();
        assert_eq!((e.line, e.column), (2, 9));
        assert!(e.message.contains("no time zone"), "{}", e.message);
    }
}
