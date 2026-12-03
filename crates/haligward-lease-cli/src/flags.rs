use std::collections::{BTreeMap, BTreeSet};

#[derive(Default, Clone)]
pub struct Flags {
    pub values: BTreeMap<String, String>,
    pub bools: BTreeSet<String>,
    pub ambiguous: BTreeSet<String>,
    pub invalid: bool,
}
impl Flags {
    pub fn get(&self, key: &str) -> &str {
        self.values.get(key).map(String::as_str).unwrap_or("")
    }
    pub fn has(&self, key: &str) -> bool {
        self.values.contains_key(key) || self.bools.contains(key)
    }
}
/// Mirrors the Go parser's conservative request-key recovery even after invalid flags.
pub fn parse_flags(args: &[String], values: &[&str], bools: &[&str]) -> Flags {
    let mut f = Flags::default();
    let mut unknown_may_consume_next = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        i += 1;
        if bools.contains(&name) {
            if inline.is_some() || f.bools.contains(name) {
                f.invalid = true;
            } else {
                f.bools.insert(name.into());
            }
            continue;
        }
        if !values.contains(&name) {
            f.invalid = true;
            if inline.is_none() {
                unknown_may_consume_next = true;
            }
            continue;
        }
        if f.values.contains_key(name) {
            f.ambiguous.insert(name.into());
            f.invalid = true;
            if inline.is_none() && i < args.len() {
                i += 1;
            }
            continue;
        }
        let value = if let Some(v) = inline {
            v.to_owned()
        } else if let Some(next) = args.get(i) {
            let next_name = next.split('=').next().unwrap_or("");
            if values.contains(&next_name) || bools.contains(&next_name) {
                String::new()
            } else {
                i += 1;
                next.clone()
            }
        } else {
            String::new()
        };
        if value.is_empty() {
            f.invalid = true;
        } else if name == "--request-id" && unknown_may_consume_next {
            f.ambiguous.insert(name.into());
        }
        f.values.insert(name.into(), value);
    }
    f
}

/// Strict configuration flags; only named repeatable options may occur more than once.
pub fn parse_config(
    args: &[String],
    values: &[&str],
    bools: &[&str],
    repeated: &[&str],
) -> Result<BTreeMap<String, Vec<String>>, &'static str> {
    let mut out = BTreeMap::<String, Vec<String>>::new();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg.as_str(), None), |(k, v)| (k, Some(v)));
        if out.contains_key(name) && !repeated.contains(&name) {
            return Err("invalid_request");
        }
        let val = if bools.contains(&name) {
            if inline.is_some() {
                return Err("invalid_request");
            }
            String::new()
        } else {
            if !values.contains(&name) {
                return Err("invalid_request");
            }
            let v = inline
                .or_else(|| iter.next().map(String::as_str))
                .ok_or("invalid_request")?;
            if v.is_empty() || (inline.is_none() && v.starts_with("--")) {
                return Err("invalid_request");
            }
            v.to_owned()
        };
        out.entry(name.into()).or_default().push(val);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn flags_can_be_cloned_but_do_not_implement_debug() {
        use super::Flags;
        trait AmbiguousIfDebug<A> {
            fn check() {}
        }
        impl<T: ?Sized> AmbiguousIfDebug<()> for T {}
        struct DebugMarker;
        impl<T: ?Sized + std::fmt::Debug> AmbiguousIfDebug<DebugMarker> for T {}
        let _ = <Flags as AmbiguousIfDebug<_>>::check;
        let mut flags = Flags::default();
        flags.values.insert("--token".into(), "fixture".into());
        assert_eq!(flags.clone().get("--token"), "fixture");
    }
}
