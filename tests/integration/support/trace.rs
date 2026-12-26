//! A `scry run --json`, sorted out: what it printed, the maps and pairs it
//! reported, how it finished, and its errors.

use std::borrow::Cow;
use std::collections::HashMap;
use std::process::Output;

use serde_json::Value;

/// A run's JSON messages, sorted out. Maps and pairs are as last reported.
#[derive(Debug)]
pub struct Trace {
    pub output: Output,
    /// Every JSON object, in order.
    pub messages: Vec<Value>,
    /// The text of each `printf`.
    pub printed: Vec<String>,
    pub errors: Vec<Value>,
    maps: HashMap<String, Vec<Value>>,
    pairs: HashMap<String, Value>,
}

impl From<Output> for Trace {
    fn from(output: Output) -> Trace {
        let messages = super::json_lines(&output.stdout);
        let mut trace = Trace {
            output,
            messages: Vec::new(),
            printed: Vec::new(),
            errors: Vec::new(),
            maps: HashMap::new(),
            pairs: HashMap::new(),
        };
        for message in &messages {
            let name = || message["name"].as_str().unwrap_or_default().to_owned();
            match message["type"].as_str() {
                Some("printf") => trace
                    .printed
                    .push(message["text"].as_str().unwrap_or_default().to_owned()),
                Some("map") => {
                    let entries = message["entries"].as_array().cloned().unwrap_or_default();
                    trace.maps.insert(name(), entries);
                }
                Some("pair") => {
                    trace.pairs.insert(name(), message.clone());
                }
                Some("error") => trace.errors.push(message.clone()),
                _ => {}
            }
        }
        trace.messages = messages;
        trace
    }
}

impl Trace {
    pub fn stdout(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.output.stdout)
    }

    pub fn stderr(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.output.stderr)
    }

    /// Checks that the run exited 0 without an error.
    #[track_caller]
    pub fn assert_ok(&self) {
        assert!(
            self.output.status.success() && self.errors.is_empty(),
            "the run failed ({}):\n{}{}",
            self.output.status,
            self.stdout(),
            self.stderr()
        );
    }

    /// Checks that the run failed with exactly one error, and gives it.
    #[track_caller]
    pub fn refused(&self) -> &Value {
        assert!(
            !self.output.status.success(),
            "the run should have failed, but exited 0:\n{}{}",
            self.stdout(),
            self.stderr()
        );
        assert_eq!(
            self.errors.len(),
            1,
            "the number of errors: {:?}",
            self.errors
        );
        &self.errors[0]
    }

    /// The messages of one type, such as `map` or `warning`.
    pub fn messages_of<'a>(&'a self, kind: &str) -> impl Iterator<Item = &'a Value> {
        self.messages.iter().filter(move |m| m["type"] == kind)
    }

    /// The `started` message.
    #[track_caller]
    pub fn started(&self) -> &Value {
        self.only("started")
    }

    /// The `finished` message.
    #[track_caller]
    pub fn finished(&self) -> &Value {
        self.only("finished")
    }

    #[track_caller]
    fn only(&self, kind: &str) -> &Value {
        self.messages_of(kind).next().unwrap_or_else(|| {
            panic!(
                "the run gave no {kind} message:\n{}{}",
                self.stdout(),
                self.stderr()
            )
        })
    }

    /// The last `map` message about `name`, with any fields besides its
    /// entries, such as `divided_by`.
    #[track_caller]
    pub fn last_map(&self, name: &str) -> &Value {
        self.messages_of("map")
            .filter(|m| m["name"] == name)
            .last()
            .unwrap_or_else(|| panic!("the run reported no map {name}"))
    }

    /// A map's entries, or `None` if the run didn't report it.
    pub fn map(&self, name: &str) -> Option<&[Value]> {
        self.maps.get(name).map(Vec::as_slice)
    }

    /// A map's entries, failing if the run didn't report it.
    #[track_caller]
    pub fn entries(&self, name: &str) -> &[Value] {
        self.map(name).unwrap_or_else(|| {
            let mut reported: Vec<&str> = self.maps.keys().map(String::as_str).collect();
            reported.sort_unstable();
            panic!(
                "the run reported no map {name} (it reported: {})\nstderr:\n{}",
                reported.join(", "),
                self.stderr()
            )
        })
    }

    /// A map's entries, sorted by key.
    #[track_caller]
    pub fn sorted_entries(&self, name: &str) -> Vec<Value> {
        let mut entries = self.entries(name).to_vec();
        entries.sort_by_key(|e| e["key"].to_string());
        entries
    }

    /// The only entry of a map, such as one without keys.
    #[track_caller]
    pub fn value(&self, name: &str) -> &Value {
        let entries = self.entries(name);
        assert_eq!(
            entries.len(),
            1,
            "the number of entries in {name}: {entries:?}"
        );
        &entries[0]
    }

    /// Each entry's key, as an array.
    #[track_caller]
    pub fn keys(&self, name: &str) -> Vec<Value> {
        self.entries(name)
            .iter()
            .map(|e| e["key"].clone())
            .collect()
    }

    /// The first part of each entry's key, which must be a string.
    #[track_caller]
    pub fn string_keys(&self, name: &str) -> Vec<&str> {
        self.entries(name)
            .iter()
            .map(|e| {
                e["key"][0]
                    .as_str()
                    .unwrap_or_else(|| panic!("a string key: {e}"))
            })
            .collect()
    }

    /// The sum of a map's counts.
    #[track_caller]
    pub fn count(&self, name: &str) -> u64 {
        self.entries(name)
            .iter()
            .map(|e| {
                e["count"]
                    .as_u64()
                    .unwrap_or_else(|| panic!("a count: {e}"))
            })
            .sum()
    }

    /// A pair's final counts, or `None` if the run didn't report any.
    pub fn pair(&self, name: &str) -> Option<&Value> {
        self.pairs.get(name)
    }
}
