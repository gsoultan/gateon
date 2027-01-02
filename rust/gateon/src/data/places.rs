// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! Where an address is, by a database in MaxMind's format. It stays in its
//! file, which the system keeps in memory as far as it is read.

use std::fs::File;
use std::io::Read;
use std::net::IpAddr;
use std::os::unix::fs::FileExt;
use std::path::Path;

use super::geoip::{Database, GAP, read};

/// How deep values may be in each other.
const DEPTH: usize = 12;
/// How many values one answer may have. Values can point at others, so a
/// small file could otherwise take for ever to read.
const MOST: u32 = 4096;
/// The largest file that is held, in bytes. `GeoLite2-City` has some 60
/// million.
const HELD: u64 = 256 << 20;
/// The longest text.
const LONGEST: u64 = 4096;

/// Where an address is.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Place {
    /// Two letters.
    pub country: String,
    /// In English.
    pub city: String,
    pub latitude: f64,
    pub longitude: f64,
}

#[derive(Debug)]
enum Value {
    Text(String),
    Real(f64),
    Whole(u64),
    Map(Vec<(String, Value)>),
    Other,
}

impl Value {
    fn get(&self, name: &str) -> Option<&Self> {
        let Self::Map(pairs) = self else { return None };
        pairs.iter().find(|(n, _)| n == name).map(|(_, value)| value)
    }

    fn text(&self) -> Option<&str> {
        if let Self::Text(text) = self { Some(text) } else { None }
    }

    fn whole(&self) -> Option<u64> {
        if let Self::Whole(whole) = self { Some(*whole) } else { None }
    }

    fn real(&self) -> Option<f64> {
        if let Self::Real(real) = self { Some(*real) } else { None }
    }
}

/// Where the bytes of a database are.
pub trait Source {
    /// Those from `at` on, when there are so many.
    fn fill(&self, bytes: &mut [u8], at: u64) -> Option<()>;
}

impl Source for File {
    fn fill(&self, bytes: &mut [u8], at: u64) -> Option<()> {
        self.read_exact_at(bytes, at).ok()
    }
}

impl Source for Vec<u8> {
    fn fill(&self, bytes: &mut [u8], at: u64) -> Option<()> {
        let from = usize::try_from(at).ok()?;
        bytes.copy_from_slice(self.get(from..from.checked_add(bytes.len())?)?);
        Some(())
    }
}

/// An open database.
#[derive(Debug)]
pub struct Places<S = File> {
    file: S,
    about: Database,
}

/// One that is held, for what asks at every request.
pub type Atlas = Places<Vec<u8>>;

impl Atlas {
    /// Reads the one at `path`, when it is one.
    pub fn read(path: &Path) -> Option<Self> {
        let about = read(path)?;
        let mut held = Vec::new();
        File::open(path).ok()?.take(HELD + 1).read_to_end(&mut held).ok()?;
        (held.len() as u64 <= HELD).then_some(Self { file: held, about })
    }
}

impl Places {
    /// Opens the one at `path`, when it is one.
    pub fn open(path: &Path) -> Option<Self> {
        let about = read(path)?;
        Some(Self { file: File::open(path).ok()?, about })
    }
}

impl<S: Source> Places<S> {
    fn bytes<const N: usize>(&self, at: u64) -> Option<[u8; N]> {
        let mut bytes = [0; N];
        self.file.fill(&mut bytes, at)?;
        Some(bytes)
    }

    fn number(&self, at: u64, length: u64) -> Option<u64> {
        let bytes = self.bytes::<8>(at)?;
        Some(bytes.iter().take(usize::try_from(length).ok()?).fold(0, |n, b| n << 8 | u64::from(*b)))
    }

    /// Where a node leads to for a bit of the address.
    fn next(&self, node: u64, bit: bool) -> Option<u64> {
        let size = self.about.record_size / 4;
        let at = node * size;
        let side = if bit { size / 2 } else { 0 };
        if self.about.record_size != 28 {
            return self.number(at + side, size / 2);
        }
        // The byte between the two has the highest bits of both.
        let [a, b, c, middle, d, e, f] = self.bytes::<7>(at)?;
        let (high, [x, y, z]) = if bit { (middle & 15, [d, e, f]) } else { (middle >> 4, [a, b, c]) };
        Some(u32::from_be_bytes([high, x, y, z]).into())
    }

    /// Where what is said of an address begins.
    fn find(&self, ip: IpAddr) -> Option<u64> {
        let (bits, length) = match (ip.to_canonical(), self.about.version) {
            (IpAddr::V4(ip), 4) => (u128::from(ip.to_bits()) << 96, 32),
            (IpAddr::V4(ip), _) => (ip.to_bits().into(), 128),
            (IpAddr::V6(_), 4) => return None,
            (IpAddr::V6(ip), _) => (ip.to_bits(), 128),
        };
        let mut node = 0;
        for i in 0..length {
            node = self.next(node, bits << i >> 127 == 1)?;
            if node >= self.about.nodes {
                break;
            }
        }
        // A node that leads to their number leads nowhere.
        node.checked_sub(self.about.nodes)?.checked_sub(GAP)
    }

    /// In which country an address is, in two capital letters. Nothing is
    /// allocated for it.
    pub fn country(&self, ip: IpAddr) -> Option<[u8; 2]> {
        let start = self.about.nodes * (self.about.record_size / 4) + GAP;
        let mut said = Said { places: self, start, left: MOST };
        let country = said.under(self.find(ip)?, b"country")?;
        let code = said.under(country, b"iso_code")?;
        let (kind, size, at) = said.head(code)?;
        let code: [u8; 2] = self.bytes(start + at).filter(|_| kind == 2 && size == 2)?;
        code.is_ascii().then(|| code.map(|letter| letter.to_ascii_uppercase()))
    }

    /// What its country is called in English.
    pub fn country_name(&self, ip: IpAddr) -> Option<String> {
        let start = self.about.nodes * (self.about.record_size / 4) + GAP;
        let (found, _) = Said { places: self, start, left: MOST }.value(self.find(ip)?, DEPTH)?;
        Some(found.get("country")?.get("names")?.get("en")?.text()?.to_owned())
    }

    /// Whose network an address is in, as `AS13335 Cloudflare, Inc.`.
    pub fn owner(&self, ip: IpAddr) -> Option<String> {
        let start = self.about.nodes * (self.about.record_size / 4) + GAP;
        let (found, _) = Said { places: self, start, left: MOST }.value(self.find(ip)?, DEPTH)?;
        let number = found.get("autonomous_system_number")?.whole()?;
        let name = found.get("autonomous_system_organization").and_then(Value::text).unwrap_or_default();
        Some(format!("AS{number} {name}").trim_end().to_owned())
    }

    /// What is said of an address.
    pub fn of(&self, ip: IpAddr) -> Option<Place> {
        let start = self.about.nodes * (self.about.record_size / 4) + GAP;
        let (found, _) = Said { places: self, start, left: MOST }.value(self.find(ip)?, DEPTH)?;
        let text = |value: Option<&Value>| value.and_then(Value::text).unwrap_or_default().to_owned();
        let location = |name| found.get("location").and_then(|l| l.get(name)).and_then(Value::real).filter(|r| r.is_finite());
        Some(Place {
            country: text(found.get("country").and_then(|c| c.get("iso_code"))).to_ascii_uppercase(),
            city: text(found.get("city").and_then(|c| c.get("names")).and_then(|n| n.get("en"))),
            latitude: location("latitude").unwrap_or_default(),
            longitude: location("longitude").unwrap_or_default(),
        })
    }
}

/// What the database says of its networks.
struct Said<'a, S> {
    places: &'a Places<S>,
    start: u64,
    left: u32,
}

impl<S: Source> Said<'_, S> {
    /// What kind of value is at `at` or where that points, how large it is,
    /// and where it begins.
    fn head(&mut self, mut at: u64) -> Option<(u8, u64, u64)> {
        loop {
            self.left = self.left.checked_sub(1)?;
            let [control, more @ ..] = self.places.bytes::<5>(self.start.checked_add(at)?)?;
            if control >> 5 != 1 {
                return self.sized(at, control, more);
            }
            at = pointer(control, more).0;
        }
    }

    fn sized(&self, at: u64, control: u8, more: [u8; 4]) -> Option<(u8, u64, u64)> {
        let (kind, at) = if control >> 5 == 0 { (more.first()?.saturating_add(7), at + 2) } else { (control >> 5, at + 1) };
        let extra = u64::from(control & 31).saturating_sub(28);
        let base = [0, 29, 285, 65_821].get(usize::try_from(extra).ok()?)?;
        let size = if extra == 0 { u64::from(control & 31) } else { base + self.places.number(self.start + at, extra)? };
        Some((kind, size, at + extra))
    }

    /// Where the value after the one at `at` begins.
    fn after(&mut self, at: u64, depth: usize) -> Option<u64> {
        let deeper = depth.checked_sub(1)?;
        let [control, more @ ..] = self.places.bytes::<5>(self.start.checked_add(at)?)?;
        if control >> 5 == 1 {
            self.left = self.left.checked_sub(1)?;
            return Some(at + 1 + pointer(control, more).1);
        }
        let (kind, size, mut at) = self.head(at)?;
        let inside = match kind {
            7 => size * 2,
            11 => size,
            14 => return Some(at),
            _ => return Some(at + size),
        };
        for _ in 0..inside {
            at = self.after(at, deeper)?;
        }
        Some(at)
    }

    /// Where what a map has under `name` begins.
    fn under(&mut self, at: u64, name: &[u8]) -> Option<u64> {
        let (7, pairs, mut at) = self.head(at)? else { return None };
        for _ in 0..pairs {
            let (kind, size, text) = self.head(at)?;
            let mut held = [0; 16];
            let is_it = kind == 2 && size == name.len() as u64 && {
                let held = held.get_mut(..name.len())?;
                self.places.file.fill(held, self.start + text)?;
                held == name
            };
            let value = self.after(at, DEPTH)?;
            if is_it {
                return Some(value);
            }
            at = self.after(value, DEPTH)?;
        }
        None
    }

    /// The value at `at`, and where the next begins.
    fn value(&mut self, at: u64, depth: usize) -> Option<(Value, u64)> {
        self.left = self.left.checked_sub(1)?;
        let deeper = depth.checked_sub(1)?;
        let from = self.start.checked_add(at)?;
        let [control, more @ ..] = self.places.bytes::<5>(from)?;
        if control >> 5 == 1 {
            let (to, length) = pointer(control, more);
            return Some((self.value(to, deeper)?.0, at + 1 + length));
        }
        let (kind, size, mut at) = self.sized(at, control, more)?;
        Some(match kind {
            2 => (Value::Text(self.text(at, size)?), at + size),
            3 => (Value::Real(f64::from_be_bytes(self.places.bytes(self.start + at)?)), at + 8),
            5 | 6 | 9 if size <= 8 => (Value::Whole(self.places.number(self.start + at, size)?), at + size),
            7 => {
                let mut pairs = Vec::new();
                for _ in 0..size {
                    let (name, next) = self.value(at, deeper)?;
                    let (value, next) = self.value(next, deeper)?;
                    at = next;
                    pairs.push((name.text()?.to_owned(), value));
                }
                (Value::Map(pairs), at)
            }
            11 => {
                for _ in 0..size {
                    at = self.value(at, deeper)?.1;
                }
                (Value::Other, at)
            }
            // A boolean is its size.
            14 => (Value::Other, at),
            _ => (Value::Other, at + size),
        })
    }

    fn text(&self, at: u64, size: u64) -> Option<String> {
        let mut text = vec![0; usize::try_from(size).ok().filter(|_| size <= LONGEST)?];
        self.places.file.fill(&mut text, self.start + at)?;
        String::from_utf8(text).ok()
    }
}

/// Where a pointer leads, and how long it is after its first byte.
fn pointer(control: u8, [a, b, c, d]: [u8; 4]) -> (u64, u64) {
    let high = control & 7;
    let (to, length) = match control >> 3 & 3 {
        0 => (u32::from_be_bytes([0, 0, high, a]), 1),
        1 => (u32::from_be_bytes([0, high, a, b]) + 2048, 2),
        2 => (u32::from_be_bytes([high, a, b, c]) + 526_336, 3),
        _ => (u32::from_be_bytes([a, b, c, d]), 4),
    };
    (to.into(), length)
}

#[cfg(test)]
pub mod tests {
    use std::fs;

    use super::*;
    use crate::data::geoip::tests::described_as;
    use crate::scratch;

    fn text(text: &str) -> Vec<u8> {
        let length = u8::try_from(text.len()).unwrap_or(0);
        let head = length.checked_sub(29).map_or(vec![2 << 5 | length], |more| vec![2 << 5 | 29, more]);
        [&head, text.as_bytes()].concat()
    }

    fn map(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let begin = vec![7 << 5 | u8::try_from(pairs.len()).unwrap_or(0)];
        pairs.iter().fold(begin, |all, (name, value)| [all, text(name), value.clone()].concat())
    }

    fn real(real: f64) -> Vec<u8> {
        [&[3 << 5 | 8][..], &real.to_be_bytes()].concat()
    }

    /// A database in which 128.0.0.0/1 is in Jakarta and the rest nowhere.
    /// A database in which every address from 128.0.0.0 on is of one owner.
    pub fn owned() -> Vec<u8> {
        let said = map(&[
            ("autonomous_system_number", vec![6 << 5 | 3, 1, 0, 2]),
            ("autonomous_system_organization", text("Example, Inc.")),
        ]);
        let tree = [&1_u32.to_be_bytes()[1..], &17_u32.to_be_bytes()[1..]].concat();
        [tree, vec![0; 16], said, described_as("GeoLite2-ASN", 24, 4)].concat()
    }

    #[test]
    fn the_owner_of_a_network_is_told() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("x.mmdb");
        fs::write(&path, owned())?;
        let of = |ip: [u8; 4]| Places::open(&path)?.owner(ip.into());
        assert_eq!((of([200, 1, 2, 3]).as_deref(), of([1, 2, 3, 4])), (Some("AS65538 Example, Inc."), None));
        fs::write(&path, jakarta(24))?;
        assert_eq!(of([200, 1, 2, 3]), None, "another database says nothing of that");
        Ok(())
    }

    pub fn jakarta(record_size: u8) -> Vec<u8> {
        // The name of the city is elsewhere, as such files have it.
        let mut said = text("Jakarta");
        let start = u32::try_from(said.len()).unwrap_or(0);
        said.extend(map(&[
            ("city", map(&[("geoname_id", vec![6 << 5 | 1, 9]), ("names", map(&[("de", text("X")), ("en", vec![1 << 5, 0])]))])),
            ("country", map(&[("iso_code", text("id")), ("names", map(&[("en", text("Indonesia"))]))])),
            ("location", map(&[("latitude", real(-6.2)), ("longitude", real(106.8))])),
            ("subdivisions", [&[1, 4][..], &text("JK")].concat()),
        ]));
        let (nowhere, here) = (1_u32, 1 + 16 + start);
        let tree = match record_size {
            24 => [&nowhere.to_be_bytes()[1..], &here.to_be_bytes()[1..]].concat(),
            28 => [&nowhere.to_be_bytes()[1..], &[0], &here.to_be_bytes()[1..]].concat(),
            _ => [nowhere.to_be_bytes(), here.to_be_bytes()].concat(),
        };
        [tree, vec![0; 16], said, described_as("GeoLite2-City", record_size, 4)].concat()
    }

    /// The lower half of all addresses is in Paris, the upper one in Jakarta.
    pub fn paris_and_jakarta() -> Vec<u8> {
        let at = |latitude, longitude| map(&[("location", map(&[("latitude", real(latitude)), ("longitude", real(longitude))]))]);
        let (paris, jakarta) = (at(48.9, 2.4), at(-6.2, 106.8));
        let tree = [17_u32, 17 + u32::try_from(paris.len()).unwrap_or(0)].map(u32::to_be_bytes).concat();
        [tree, vec![0; 16], paris, jakarta, described_as("GeoLite2-City", 32, 4)].concat()
    }

    #[test]
    fn an_address_is_found_where_the_database_has_it() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("x.mmdb");
        for size in [24, 28, 32] {
            fs::write(&path, jakarta(size))?;
            let places = Places::open(&path);
            let of = |ip: &str| places.as_ref().and_then(|p| p.of(ip.parse().ok()?));
            let jakarta = Place { country: "ID".into(), city: "Jakarta".into(), latitude: -6.2, longitude: 106.8 };
            assert_eq!(of("200.1.2.3"), Some(jakarta.clone()), "{size}");
            assert_eq!(of("::ffff:200.1.2.3"), Some(jakarta), "{size}");
            assert_eq!((of("1.2.3.4"), of("2001:db8::1")), (None, None), "{size}");
            let atlas = Atlas::read(&path);
            let country = |ip: &str| atlas.as_ref().and_then(|a| a.country(ip.parse().ok()?));
            assert_eq!((country("200.1.2.3"), country("1.2.3.4"), country("::1")), (Some(*b"ID"), None, None), "{size}");
        }
        Ok(())
    }

    #[test]
    fn a_node_of_28_bits_has_its_highest_in_the_middle() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("x");
        fs::write(&path, [1, 2, 3, 0xA5, 4, 5, 6, 0])?;
        let about = Database { record_size: 28, ..Database::default() };
        let places = Places { file: File::open(&path)?, about };
        assert_eq!((places.next(0, false), places.next(0, true)), (Some(0x0A01_0203), Some(0x0504_0506)));
        Ok(())
    }

    #[test]
    fn a_damaged_database_is_an_answer_and_no_hang() -> beerus::Result<()> {
        let dir = scratch::Dir::new()?;
        let path = dir.path().join("x.mmdb");
        let good = jakarta(24);
        for at in 0..good.len() {
            for byte in [0, 0x1f, 0x20, 0x27, 0x3f, 0xe0, 0xff] {
                let mut bad = good.clone();
                bad.iter_mut().skip(at).take(1).for_each(|b| *b = byte);
                fs::write(&path, bad)?;
                let _ = Places::open(&path).and_then(|p| p.of([200, 1, 2, 3].into()));
                let _ = Atlas::read(&path).and_then(|a| a.country([200, 1, 2, 3].into()));
            }
        }
        // Maps whose every value is the next map: few bytes, and very many
        // values.
        let mut said = vec![7 << 5];
        for _ in 0..5 {
            let to = u8::try_from(said.len()).unwrap_or(0).saturating_sub(if said.len() == 1 { 1 } else { 33 });
            let next = [0x41, b'a', 0x20, to];
            said.extend([&[7 << 5 | 8][..], &next.repeat(8)].concat());
        }
        let here = u8::try_from(said.len() - 33 + 17).unwrap_or(0);
        fs::write(&path, [&[0, 0, 1, 0, 0, here][..], &[0; 16], &said, &described_as("City", 24, 4)].concat())?;
        let places = Places::open(&path);
        assert!(places.is_some() && places.and_then(|p| p.of([200, 1, 2, 3].into())).is_none());
        assert!(Atlas::read(&path).is_some_and(|a| a.country([200, 1, 2, 3].into()).is_none()));
        Ok(())
    }
}
