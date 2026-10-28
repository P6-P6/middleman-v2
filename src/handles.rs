//! Sealed values. When an action seals a column, the requester gets a random handle
//! instead of the value. It can pass that handle to another action that asks for a
//! handle from that exact column, and the middleman swaps the real value back in.
//!
//! So an AI can move an email address into a ticket without ever reading it, and a
//! prompt injection that says "use attacker@evil.example instead" has nothing to work
//! with: a typed address is not a handle.
//!
//! Handles are bound to the requester that received them, expire after an hour, and
//! live only in this process's memory.

use crate::plan::Val;
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

const TTL: Duration = Duration::from_secs(3600);
const MAX_HANDLES: usize = 100_000;

struct Sealed {
    value: Val,
    table: String,
    column: String,
    requester: String,
    minted: Instant,
}

#[derive(Default)]
pub struct HandleStore {
    map: HashMap<String, Sealed>,
    order: VecDeque<String>,
}

/// Random bytes from the operating system. Fails closed if none are available.
pub fn random_hex(bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| format!("no secure randomness available: {e}"))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

impl HandleStore {
    pub fn mint(&mut self, value: Val, table: &str, column: &str, requester: &str) -> Result<String, String> {
        while self.map.len() >= MAX_HANDLES {
            match self.order.pop_front() {
                Some(old) => {
                    self.map.remove(&old);
                }
                None => break,
            }
        }
        let id = format!("h_{}", random_hex(16)?);
        self.map.insert(
            id.clone(),
            Sealed {
                value,
                table: table.to_owned(),
                column: column.to_owned(),
                requester: requester.to_owned(),
                minted: Instant::now(),
            },
        );
        self.order.push_back(id.clone());
        Ok(id)
    }

    /// The value behind `id`, only if it belongs to `requester`, came from `table.column`,
    /// and has not expired.
    pub fn resolve(&mut self, id: &str, requester: &str, table: &str, column: &str) -> Option<Val> {
        let s = self.map.get(id)?;
        if s.minted.elapsed() > TTL {
            self.map.remove(id);
            return None;
        }
        (s.requester == requester && s.table == table && s.column == column).then(|| s.value.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_are_bound_to_owner_and_origin() {
        let mut store = HandleStore::default();
        let h = store.mint(Val::Text("ada@example.com".into()), "customers", "email", "support").unwrap();
        assert!(crate::inputs::is_handle(&h));
        assert_eq!(store.resolve(&h, "support", "customers", "email"), Some(Val::Text("ada@example.com".into())));
        assert_eq!(store.resolve(&h, "billing", "customers", "email"), None, "another requester");
        assert_eq!(store.resolve(&h, "support", "customers", "ssn"), None, "another column");
        assert_eq!(store.resolve("h_00000000000000000000000000000000", "support", "customers", "email"), None);
        let h2 = store.mint(Val::Int(1), "customers", "email", "support").unwrap();
        assert_ne!(h, h2);
    }
}
