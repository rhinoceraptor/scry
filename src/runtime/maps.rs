//! Reading and clearing the script's maps from userspace.
//!
//! aya's typed maps need key and value types whose sizes are known at compile
//! time, but the sizes in a script are only known when the script is compiled.
//! So this module reads and writes them as bytes, with [`raw`]. The errors map
//! always has the same type, and is read with aya.

use anyhow::{Context, Result, bail};
use aya::maps::{Map, MapData, PerCpuArray, PerCpuValues};

use crate::codegen::lower::{CompiledMap, KeyLayout, value_size};
use std::collections::BTreeMap;

use super::raw;
use super::shown::Shown;
use super::stacks::Image;
use crate::protocol::{Aggregate, Bucket, Linear, MapEntry, Point, Value};
use crate::types::{Frames, JOIN_ARG_LEN, JOIN_ARGS, MapValue, SeriesValue, Type};

// Keys, each with its per-CPU values. A value is one `u64`, or two for `min`,
// `max`, `avg`, `stats` and `tseries`.
type Raw = Vec<(Vec<u8>, Vec<[u64; 2]>)>;

/// Names a stack from its key. The arguments are the hash of its frames (or
/// the error that kept it from being recorded), the frames to show, and the
/// process for a user stack.
pub type StackNamer<'a> = &'a dyn Fn(u64, Frames, Option<Image>) -> Value;

/// Reads every entry of a map, merged across CPUs. `stacks` names the stacks
/// in the map's keys, if there are any.
pub fn read_map(
    compiled: &CompiledMap,
    map: &Map,
    stacks: Option<StackNamer>,
    shown: &Shown,
) -> Result<Vec<MapEntry>> {
    Ok(merge_entries(
        compiled,
        read_words(compiled, map)?,
        stacks,
        shown,
    ))
}

// Decodes the entries of a map, as returned by `read_words`, and merges the
// values of all CPUs.
pub(crate) fn merge_entries(
    compiled: &CompiledMap,
    entries: Vec<(Vec<u8>, Vec<u64>)>,
    stacks: Option<StackNamer>,
    shown: &Shown,
) -> Vec<MapEntry> {
    if compiled.is_raw() {
        return entries
            .into_iter()
            .map(|(key, words)| MapEntry {
                key: decode_key(&compiled.key, &key, stacks, shown),
                value: Aggregate::Value(raw_value(compiled, &words, shown)),
            })
            .collect();
    }
    let raw = split_cpus(compiled, entries);
    if let MapValue::Tseries { interval, .. } = compiled.info.value {
        return merge_tseries(compiled, &raw)
            .into_iter()
            .map(|(key, values)| MapEntry {
                key: decode_key(&compiled.key, &key, stacks, shown),
                value: Aggregate::Tseries {
                    interval,
                    points: series_points(compiled.info.value, interval, &values, shown),
                },
            })
            .collect();
    }
    if compiled.has_buckets() {
        return merge_hist(compiled, raw, stacks, shown);
    }
    raw.into_iter()
        .filter_map(|(key, cpus)| {
            Some(MapEntry {
                key: decode_key(&compiled.key, &key, stacks, shown),
                value: merge(compiled.info.value, &cpus)?,
            })
        })
        .collect()
}

// Decodes a value from a map of strings or tuples. A string ends at its first
// NUL.
fn raw_value(compiled: &CompiledMap, words: &[u64], shown: &Shown) -> Value {
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    if let Some(layout) = compiled.tuple_layout() {
        return Value::Tuple(decode_key(&layout, &bytes, None, shown));
    }
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Value::Str(bytes[..end].to_vec())
}

/// Lays out a key for a lookup. `values` is the key in the script, which can
/// only have integers and strings. As in the kernel, a string is cut at its
/// first NUL and followed by zeros.
pub fn encode_key(compiled: &CompiledMap, values: &[Value]) -> Vec<u8> {
    let mut key = vec![0; compiled.kernel_key_size() as usize];
    for (&(ty, offset), value) in compiled.key.fields.iter().zip(values) {
        let offset = offset as usize;
        match (ty, value) {
            (Type::Str { len }, Value::Str(bytes)) => {
                let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
                let end = end.min(len);
                key[offset..offset + end].copy_from_slice(&bytes[..end]);
            }
            (_, Value::Int(n)) => key[offset..offset + 8].copy_from_slice(&n.to_le_bytes()),
            (_, Value::Uint(n)) => key[offset..offset + 8].copy_from_slice(&n.to_le_bytes()),
            _ => unreachable!("the type checker allows integer and string keys only"),
        }
    }
    key
}

/// What a map has for a key.
pub enum Entry {
    /// The map doesn't have the key.
    Missing,
    /// The map has the key, but there is nothing in the entry, such as a
    /// `min`, `max` or `avg` after `zero()`.
    Empty,
    Value(Aggregate),
}

/// Returns the entry for a key laid out by [`encode_key`], merged across CPUs.
pub fn lookup(compiled: &CompiledMap, map: &Map, key: &[u8], shown: &Shown) -> Result<Entry> {
    let key = if compiled.is_array() { &ARRAY_KEY } else { key };
    let Some(words) = raw::get(map, key, value_words(compiled)?)? else {
        return Ok(Entry::Missing);
    };
    if compiled.is_raw() {
        let value = raw_value(compiled, &words, shown);
        return Ok(Entry::Value(Aggregate::Value(value)));
    }
    Ok(
        match merge(compiled.info.value, &by_cpu(compiled, &words)) {
            Some(value) => Entry::Value(value),
            None => Entry::Empty,
        },
    )
}

// The kernel's key for the only entry of an array.
const ARRAY_KEY: [u8; 4] = [0; 4];

// Returns the size of a map's value in `u64`s. If each CPU has a value of its
// own, this is the size of all of them together.
fn value_words(compiled: &CompiledMap) -> Result<usize> {
    let words = value_size(compiled.info.value) as usize / 8;
    if compiled.is_shared() {
        return Ok(words);
    }
    let cpus = aya::util::nr_cpus()
        .map_err(|(path, err)| anyhow::Error::new(err).context(format!("reading {path}")))?;
    Ok(words * cpus.get() as usize)
}

// Splits the words of an entry into the value of each CPU. A shared map has a
// single value.
fn by_cpu(compiled: &CompiledMap, words: &[u64]) -> Vec<[u64; 2]> {
    words
        .chunks(value_size(compiled.info.value) as usize / 8)
        .map(|value| [value[0], value.get(1).copied().unwrap_or(0)])
        .collect()
}

// Reads every key and value of a map. The value of a per-CPU map has the words
// of each CPU in turn. An array has one entry, which is returned with an empty
// key.
fn read_words(compiled: &CompiledMap, map: &Map) -> Result<Vec<(Vec<u8>, Vec<u64>)>> {
    let words = value_words(compiled)?;
    if compiled.is_array() {
        let value = raw::get(map, &ARRAY_KEY, words)?.context("an array has no entry")?;
        return Ok(vec![(Vec::new(), value)]);
    }
    let key_size = compiled.kernel_key_size() as usize;
    if compiled.is_lru() {
        // `raw::entries` asks for the key after each key, but the kernel
        // starts over if that key is gone. If probes keep adding keys, which
        // evicts others, such a read might never end.
        return raw::batch(map, key_size, words);
    }
    raw::entries(map, key_size, words)
}

// Reads every key of a map with its values: one per CPU, or a single one for a
// shared map.
fn read_raw(compiled: &CompiledMap, map: &Map) -> Result<Raw> {
    Ok(split_cpus(compiled, read_words(compiled, map)?))
}

fn split_cpus(compiled: &CompiledMap, entries: Vec<(Vec<u8>, Vec<u64>)>) -> Raw {
    entries
        .into_iter()
        .map(|(key, words)| (key, by_cpu(compiled, &words)))
        .collect()
}

/// Reads the keys of a hash map, without their values. An array has no keys.
pub fn read_keys(compiled: &CompiledMap, map: &Map) -> Result<Vec<Vec<u8>>> {
    if compiled.is_array() {
        return Ok(Vec::new());
    }
    let entries = read_words(compiled, map)?;
    Ok(entries.into_iter().map(|(key, _)| key).collect())
}

/// Removes every entry of a map. A map with no key is a one-entry array, so
/// its entry is zeroed instead.
pub fn clear_map(compiled: &CompiledMap, map: &Map) -> Result<()> {
    if compiled.is_array() {
        return zero_map(compiled, map);
    }
    for key in read_keys(compiled, map)? {
        raw::delete(map, &key)?;
    }
    Ok(())
}

/// Zeroes one counter in the errors map.
pub fn zero_counter(map: &mut Map, index: u32, cpus: usize) -> Result<()> {
    let mut array: PerCpuArray<&mut MapData, u64> = map.try_into()?;
    array.set(index, PerCpuValues::try_from(vec![0; cpus])?, 0)?;
    Ok(())
}

/// Like [`read_counter`], but for a counter that probes also decrease. The
/// value of a single CPU can be negative.
pub fn read_balance(map: &Map, index: u32) -> Result<i64> {
    let array: PerCpuArray<&MapData, u64> = map.try_into()?;
    let cpus = array.get(&index, 0)?;
    Ok(cpus
        .iter()
        .fold(0, |sum: i64, n| sum.wrapping_add(*n as i64)))
}

/// Returns the sum of one counter in the errors map across CPUs.
pub fn read_counter(map: &Map, index: u32) -> Result<u64> {
    let array: PerCpuArray<&MapData, u64> = map.try_into()?;
    Ok(sum(&array.get(&index, 0)?))
}

/// Sets every value of a map to zero but keeps its keys, for `zero()`. If a
/// probe deletes a key in the meantime, it stays deleted.
pub fn zero_map(compiled: &CompiledMap, map: &Map) -> Result<()> {
    if compiled.is_raw() {
        bail!("a map of strings can't be zeroed");
    }
    let zeros = vec![0; value_words(compiled)?];
    if compiled.is_array() {
        raw::replace(map, &ARRAY_KEY, &zeros)?;
        return Ok(());
    }
    for key in read_keys(compiled, map)? {
        // Continue if this fails. A map that evicts entries may have no room
        // for the new value while probes are adding keys.
        let _ = raw::replace(map, &key, &zeros);
    }
    Ok(())
}

/// Keeps the `keep` largest entries of a map, in the order used by
/// `print(@m, keep)`, and removes the rest, for `trunc()`. All buckets of a
/// histogram count as one entry. Returns how many of the kernel's keys were
/// removed.
pub fn trunc_map(compiled: &CompiledMap, map: &Map, keep: usize) -> Result<usize> {
    if compiled.is_raw() {
        bail!("a map of strings can't be truncated");
    }
    if compiled.is_array() {
        return Ok(0);
    }
    let raw = read_raw(compiled, map)?;
    // As in `print()`, a series is as large as its latest value.
    let series = matches!(compiled.info.value, MapValue::Tseries { .. })
        .then(|| merge_tseries(compiled, &raw));
    // The raw keys of each entry, in key order. A histogram's entry has
    // several.
    let key_size = compiled.key.size as usize;
    let mut entries: BTreeMap<Vec<u8>, (i128, Vec<Vec<u8>>)> = BTreeMap::new();
    for (key, cpus) in raw {
        let prefix = key[..key_size.min(key.len())].to_vec();
        let size = if let Some(series) = &series {
            let latest = series
                .get(&prefix)
                .and_then(|values| values.last_key_value());
            latest.map_or(i128::MIN, |(_, value)| {
                Aggregate::Value(int(value[0], compiled.info.value.is_signed())).magnitude()
            })
        } else if compiled.has_buckets() {
            cpus.iter().fold(0i128, |t, v| t + i128::from(v[0]))
        } else {
            // An entry with nothing in it isn't shown, so rank it last.
            merge(compiled.info.value, &cpus).map_or(i128::MIN, |a| a.magnitude())
        };
        let entry = entries.entry(prefix).or_insert((0, Vec::new()));
        entry.0 = if compiled.info.value.is_hist() {
            entry.0 + size
        } else {
            size
        };
        entry.1.push(key);
    }
    let mut ranked: Vec<(i128, Vec<Vec<u8>>)> = entries.into_values().collect();
    // Put the largest first, with ties in key order, like `print()`.
    ranked.sort_by_key(|(size, _)| std::cmp::Reverse(*size));
    let mut removed = 0;
    for key in ranked.into_iter().skip(keep).flat_map(|(_, keys)| keys) {
        removed += usize::from(raw::delete(map, &key)?);
    }
    Ok(removed)
}

/// The values of a series. The key is the number of the interval since boot,
/// and the value is `[value, time last updated]`.
type Series = BTreeMap<u64, [u64; 2]>;

/// Gathers the buckets of each key's series, merging the values of all CPUs
/// for each interval. Only as many intervals are kept as the script asked for,
/// up to the latest one of the key. A bucket whose last update, on one CPU or
/// on all, is older than that is left out.
fn merge_tseries(compiled: &CompiledMap, raw: &Raw) -> BTreeMap<Vec<u8>, Series> {
    let MapValue::Tseries {
        signed,
        interval,
        intervals,
        keeps,
    } = compiled.info.value
    else {
        unreachable!("only called for a series")
    };
    let mut keys: BTreeMap<Vec<u8>, Series> = BTreeMap::new();
    for (key, cpus) in raw {
        for &[value, at] in cpus.iter().filter(|[_, at]| *at != 0) {
            let series = keys
                .entry(key[..compiled.key.size as usize].to_vec())
                .or_default();
            let Some(merged) = series.get_mut(&(at / interval)) else {
                series.insert(at / interval, [value, at]);
                continue;
            };
            merged[0] = match keeps {
                SeriesValue::Last if at > merged[1] => value,
                SeriesValue::Last => merged[0],
                SeriesValue::Sum => merged[0].wrapping_add(value),
                SeriesValue::Min if signed => (merged[0] as i64).min(value as i64) as u64,
                SeriesValue::Min => merged[0].min(value),
                SeriesValue::Max if signed => (merged[0] as i64).max(value as i64) as u64,
                SeriesValue::Max => merged[0].max(value),
            };
            merged[1] = merged[1].max(at);
        }
    }
    for series in keys.values_mut() {
        let latest = series.last_key_value().map_or(0, |(&number, _)| number);
        series.retain(|&number, _| latest - number < u64::from(intervals));
    }
    keys
}

fn series_points(value: MapValue, interval: u64, series: &Series, shown: &Shown) -> Vec<Point> {
    series
        .iter()
        .map(|(number, &[n, _])| {
            let (start, time) = shown.wall_time(number * interval);
            Point {
                start,
                time,
                value: int(n, value.is_signed()),
            }
        })
        .collect()
}

fn int(n: u64, signed: bool) -> Value {
    if signed {
        Value::Int(n as i64)
    } else {
        Value::Uint(n)
    }
}

/// Gathers the entries of a histogram, which has one per key and bucket, into
/// one entry per key with its buckets in order.
fn merge_hist(
    compiled: &CompiledMap,
    raw: Raw,
    stacks: Option<StackNamer>,
    shown: &Shown,
) -> Vec<MapEntry> {
    let key_size = compiled.key.size as usize;
    let mut keys: BTreeMap<Vec<u8>, Vec<Bucket>> = BTreeMap::new();
    for (key, cpus) in raw {
        let count = cpus.iter().fold(0u64, |t, v| t.saturating_add(v[0]));
        if count == 0 {
            continue;
        }
        let mut index = [0; 8];
        index.copy_from_slice(&key[key_size..key_size + 8]);
        let bucket = Bucket {
            index: u64::from_le_bytes(index) as u32,
            count,
        };
        keys.entry(key[..key_size].to_vec())
            .or_default()
            .push(bucket);
    }
    keys.into_iter()
        .map(|(key, mut buckets)| {
            buckets.sort_by_key(|b| b.index);
            let value = match compiled.info.value {
                MapValue::Lhist { min, max, step, .. } => Aggregate::Lhist {
                    linear: Linear { min, max, step },
                    buckets,
                },
                MapValue::Llhist { log, .. } => Aggregate::Llhist { log, buckets },
                _ => Aggregate::Hist(buckets),
            };
            MapEntry {
                key: decode_key(&compiled.key, &key, stacks, shown),
                value,
            }
        })
        .collect()
}

/// Merges the per-CPU values of one entry. Returns `None` if there is nothing
/// in the entry, which is a `min` or `max` that no CPU has set, or an `avg` of
/// no values.
fn merge(value: MapValue, cpus: &[[u64; 2]]) -> Option<Aggregate> {
    let total = |word: usize| cpus.iter().fold(0u64, |t, v| t.wrapping_add(v[word]));
    Some(match value {
        MapValue::Hist { .. } | MapValue::Lhist { .. } | MapValue::Llhist { .. } => {
            unreachable!("histograms are merged by merge_hist")
        }
        MapValue::Tseries { .. } => unreachable!("series are merged by merge_tseries"),
        MapValue::Str { .. } | MapValue::Tuple(_) => {
            unreachable!("strings and tuples are decoded by raw_value")
        }
        MapValue::Count => Aggregate::Count(cpus.iter().fold(0u64, |t, v| t.saturating_add(v[0]))),
        // There is one shared value, which is read like the value of a single
        // CPU.
        MapValue::Value { signed } => Aggregate::Value(int(cpus[0][0], signed)),
        MapValue::Sum { signed } => Aggregate::Sum(int(total(0), signed)),
        MapValue::Min { signed } | MapValue::Max { signed } => {
            let set = cpus.iter().filter(|v| v[1] != 0).map(|v| v[0]);
            let best = match (value, signed) {
                (MapValue::Min { .. }, false) => set.min(),
                (MapValue::Min { .. }, true) => set.map(|n| n as i64).min().map(|n| n as u64),
                (_, false) => set.max(),
                (_, true) => set.map(|n| n as i64).max().map(|n| n as u64),
            }?;
            if let MapValue::Min { .. } = value {
                Aggregate::Min(int(best, signed))
            } else {
                Aggregate::Max(int(best, signed))
            }
        }
        MapValue::Avg { signed } | MapValue::Stats { signed } => {
            let (sum, count) = (total(0), total(1));
            if count == 0 {
                return None;
            }
            let average = if signed {
                (sum as i64).wrapping_div(count as i64) as u64
            } else {
                sum / count
            };
            if let MapValue::Stats { .. } = value {
                Aggregate::Stats {
                    count,
                    average: int(average, signed),
                    total: int(sum, signed),
                }
            } else {
                Aggregate::Avg {
                    average: int(average, signed),
                    count,
                }
            }
        }
    })
}

pub fn sum(values: &[u64]) -> u64 {
    values.iter().fold(0, |sum, n| sum.saturating_add(*n))
}

/// Decodes the bytes of a key or record into values, laid out as in `layout`.
/// `stacks` names stacks, which only keys can have, and `shown` converts
/// formatted values to text.
pub fn decode_key(
    layout: &KeyLayout,
    bytes: &[u8],
    stacks: Option<StackNamer>,
    shown: &Shown,
) -> Vec<Value> {
    let word = |offset: usize| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
    layout
        .fields
        .iter()
        .map(|&(ty, offset)| {
            let offset = offset as usize;
            match ty {
                Type::Int { signed } => {
                    let mut int = [0; 8];
                    int.copy_from_slice(&bytes[offset..offset + 8]);
                    if signed {
                        Value::Int(i64::from_le_bytes(int))
                    } else {
                        Value::Uint(u64::from_le_bytes(int))
                    }
                }
                Type::Formatted(how) => shown.show(how, word(offset)),
                Type::UserSymbol => Value::Str(
                    shown
                        .symbols
                        .frame(Image::from_word(word(offset + 8)), word(offset))
                        .into_bytes(),
                ),
                Type::Prefix { max } => {
                    let len = (word(offset) as usize).min(max);
                    Value::Bytes(bytes[offset + 8..offset + 8 + len].to_vec())
                }
                Type::Bytes { len, address: true } => {
                    Value::Str(super::shown::address(&bytes[offset..offset + len]).into_bytes())
                }
                Type::Bytes {
                    len,
                    address: false,
                } => Value::Bytes(bytes[offset..offset + len].to_vec()),
                Type::Joined => {
                    // Join the strings up to the first empty slot with spaces.
                    let slots =
                        bytes[offset..offset + JOIN_ARGS * JOIN_ARG_LEN].chunks(JOIN_ARG_LEN);
                    let strings: Vec<&[u8]> = slots
                        .map(|slot| {
                            &slot[..slot.iter().position(|&b| b == 0).unwrap_or(slot.len())]
                        })
                        .take_while(|s| !s.is_empty())
                        .collect();
                    Value::Str(strings.join(&b' '))
                }
                Type::Stack { user, frames } => {
                    let name = stacks.expect("a way to name stacks for a key with stacks");
                    name(
                        word(offset),
                        frames,
                        user.then(|| Image::from_word(word(offset + 8))),
                    )
                }
                Type::Str { len } => {
                    let field = &bytes[offset..offset + len];
                    let end = field.iter().position(|&b| b == 0).unwrap_or(len);
                    Value::Str(field[..end].to_vec())
                }
                Type::Tuple(elements) => Value::Tuple(decode_key(
                    &KeyLayout::new(elements),
                    &bytes[offset..],
                    stacks,
                    shown,
                )),
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_keys_as_the_kernel_lays_them_out() {
        let compiled = CompiledMap {
            info: crate::types::MapInfo {
                name: Some("m".to_string()),
                key: vec![Type::I64, Type::Str { len: 8 }],
                value: MapValue::Count,
                span: crate::syntax::span::Span::new(0, 0),
                deleted: false,
                declared: None,
            },
            map: crate::codegen::insn::MapId(0),
            key: KeyLayout::new(&[Type::I64, Type::Str { len: 8 }]),
            stored: None,
        };
        let mut expected = vec![0; 16];
        expected[..8].copy_from_slice(&(-2i64).to_le_bytes());
        expected[8..10].copy_from_slice(b"sh");
        let key = |s: &[u8]| encode_key(&compiled, &[Value::Int(-2), Value::Str(s.to_vec())]);
        assert_eq!(key(b"sh"), expected);
        // A string is cut at a NUL, as in the kernel, and at the length of the
        // key.
        assert_eq!(key(b"sh\0junk"), expected);
        expected[8..].copy_from_slice(b"too long");
        assert_eq!(key(b"too long by far"), expected);
    }

    #[test]
    fn bounds_lengths_from_the_kernel() {
        let layout = KeyLayout::new(&[Type::Prefix { max: 3 }, Type::U64]);
        let mut bytes = vec![0xff; 24];
        bytes[8..11].copy_from_slice(b"a\0b");
        assert_eq!(
            decode_key(&layout, &bytes, None, &Shown::default()),
            [Value::Bytes(b"a\0b".to_vec()), Value::Uint(u64::MAX)]
        );
    }

    #[test]
    fn decodes_keys() {
        let layout = KeyLayout::new(&[Type::U64, Type::Str { len: 16 }, Type::I64]);
        let mut bytes = vec![0; 32];
        bytes[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        bytes[8..12].copy_from_slice(b"bash");
        bytes[24..].copy_from_slice(&(-2i64).to_le_bytes());
        assert_eq!(
            decode_key(&layout, &bytes, None, &Shown::default()),
            [
                Value::Uint(u64::MAX),
                Value::Str(b"bash".to_vec()),
                Value::Int(-2)
            ]
        );
        bytes[8..24].copy_from_slice(b"sixteen-byte-nam");
        assert_eq!(
            decode_key(&layout, &bytes, None, &Shown::default())[1],
            Value::Str(b"sixteen-byte-nam".to_vec())
        );
    }

    #[test]
    fn gathers_histogram_buckets_by_key() {
        use crate::syntax::span::Span;
        use crate::types::MapInfo;
        let compiled = CompiledMap {
            info: MapInfo {
                name: Some("h".to_string()),
                key: vec![Type::U64],
                value: MapValue::Hist { signed: false },
                span: Span::new(0, 0),
                deleted: false,
                declared: None,
            },
            map: crate::codegen::insn::MapId(0),
            key: KeyLayout::new(&[Type::U64]),
            stored: None,
        };
        let key = |k: u64, bucket: u64| [k.to_le_bytes(), bucket.to_le_bytes()].concat();
        let raw = vec![
            (key(7, 4), vec![[1, 0], [2, 0]]),
            (key(9, 1), vec![[0, 0], [0, 0]]),
            (key(7, 2), vec![[5, 0], [0, 0]]),
        ];
        assert_eq!(
            merge_hist(&compiled, raw, None, &Shown::default()),
            [MapEntry {
                key: vec![Value::Uint(7)],
                value: Aggregate::Hist(vec![
                    Bucket { index: 2, count: 5 },
                    Bucket { index: 4, count: 3 },
                ]),
            }]
        );
    }

    // Returns the points found by `merge_tseries` for a single key, as the
    // number and value of each interval.
    fn merged_series(keeps: SeriesValue, signed: bool, raw: Raw) -> Vec<(u64, u64)> {
        use crate::syntax::span::Span;
        use crate::types::MapInfo;
        let compiled = CompiledMap {
            info: MapInfo {
                name: Some("t".to_string()),
                key: vec![Type::U64],
                value: MapValue::Tseries {
                    signed,
                    interval: 100,
                    intervals: 3,
                    keeps,
                },
                span: Span::new(0, 0),
                deleted: false,
                declared: None,
            },
            map: crate::codegen::insn::MapId(0),
            key: KeyLayout::new(&[Type::U64]),
            stored: None,
        };
        let keys = merge_tseries(&compiled, &raw);
        assert_eq!(keys.len(), 1);
        keys.into_values()
            .flatten()
            .map(|(number, [value, _])| (number, value))
            .collect()
    }

    // Three buckets of one key on three CPUs, at intervals 10, 11 and 12. On
    // the second CPU, bucket 1 is still at interval 7, because that CPU hasn't
    // updated it since. No CPU has updated bucket 2 since interval 8.
    fn series_buckets() -> Raw {
        let key = |bucket: u64| [7u64.to_le_bytes(), bucket.to_le_bytes()].concat();
        vec![
            (key(1), vec![[5, 1010], [99, 710], [3, 1050]]),
            (key(2), vec![[88, 810], [0, 0], [0, 0]]),
            (key(0), vec![[4, 1200], [0, 0], [-6i64 as u64, 1299]]),
        ]
    }

    #[test]
    fn merges_the_last_value_of_each_interval() {
        assert_eq!(
            merged_series(SeriesValue::Last, true, series_buckets()),
            [(10, 3), (12, -6i64 as u64)]
        );
    }

    #[test]
    fn merges_the_sum_of_each_interval() {
        assert_eq!(
            merged_series(SeriesValue::Sum, true, series_buckets()),
            [(10, 8), (12, -2i64 as u64)]
        );
    }

    #[test]
    fn merges_the_extremes_of_each_interval() {
        assert_eq!(
            merged_series(SeriesValue::Min, true, series_buckets()),
            [(10, 3), (12, -6i64 as u64)]
        );
        assert_eq!(
            merged_series(SeriesValue::Max, true, series_buckets()),
            [(10, 5), (12, 4)]
        );
        // The same bits are the largest value when unsigned.
        assert_eq!(
            merged_series(SeriesValue::Max, false, series_buckets()),
            [(10, 5), (12, -6i64 as u64)]
        );
    }

    #[test]
    fn merges_values_across_cpus() {
        let neg = |n: i64| n as u64;
        let cpus = [[5, 1], [0, 0], [neg(-3), 1]];
        assert_eq!(
            merge(MapValue::Count, &[[2, 0], [u64::MAX, 0]]),
            Some(Aggregate::Count(u64::MAX))
        );
        assert_eq!(
            merge(MapValue::Sum { signed: true }, &cpus),
            Some(Aggregate::Sum(Value::Int(2)))
        );
        // The CPU that never set a value is left out, so its 0 isn't the
        // smallest.
        assert_eq!(
            merge(MapValue::Min { signed: true }, &cpus),
            Some(Aggregate::Min(Value::Int(-3)))
        );
        assert_eq!(
            merge(MapValue::Max { signed: true }, &cpus),
            Some(Aggregate::Max(Value::Int(5)))
        );
        assert_eq!(
            merge(MapValue::Min { signed: false }, &cpus),
            Some(Aggregate::Min(Value::Uint(5)))
        );
        assert_eq!(merge(MapValue::Max { signed: false }, &[[0, 0]]), None);
        // avg: (10 + -17) / (2 + 1), rounded toward zero.
        let avg = [[10, 2], [neg(-17), 1]];
        assert_eq!(
            merge(MapValue::Avg { signed: true }, &avg),
            Some(Aggregate::Avg {
                average: Value::Int(-2),
                count: 3
            })
        );
        assert_eq!(merge(MapValue::Avg { signed: false }, &[[0, 0]]), None);
        assert_eq!(
            merge(MapValue::Stats { signed: true }, &avg),
            Some(Aggregate::Stats {
                count: 3,
                average: Value::Int(-2),
                total: Value::Int(-7),
            })
        );
    }
}
