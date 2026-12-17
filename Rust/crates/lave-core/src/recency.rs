//! Exact least-recently-used ordering for DNS, Fake-IP and route stickiness.
//!
//! One dense slot per active key. The index map owns the keys, and a circular
//! list of its indices records recency. Moving an entry changes a fixed number
//! of indices. Hits never append to a log or periodically scan the whole map
//! while packet processing is waiting on a mutex.

use indexmap::IndexMap;
use std::hash::Hash;

pub use indexmap::Equivalent;

#[derive(Debug)]
struct Slot<V> {
    prev: usize,
    next: usize,
    value: V,
}

#[derive(Debug)]
pub struct RecencyMap<K, V> {
    slots: IndexMap<K, Slot<V>>,
    oldest: usize,
}

impl<K, V> Default for RecencyMap<K, V> {
    fn default() -> Self {
        Self {
            slots: IndexMap::new(),
            oldest: 0,
        }
    }
}

impl<K: Hash + Eq, V> RecencyMap<K, V> {
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Oldest value without changing recency. Useful for comparing shard heads.
    pub fn oldest(&self) -> Option<&V> {
        self.slots
            .get_index(self.oldest)
            .map(|(_, slot)| &slot.value)
    }

    /// Inspect without keeping the entry alive.
    pub fn peek<Q: Hash + Equivalent<K> + ?Sized>(&self, key: &Q) -> Option<&V> {
        self.slots.get(key).map(|slot| &slot.value)
    }

    /// A miss or rejected (e.g. expired) entry does not change the order.
    pub fn get_if<Q: Hash + Equivalent<K> + ?Sized>(
        &mut self,
        key: &Q,
        usable: impl FnOnce(&V) -> bool,
    ) -> Option<&mut V> {
        let index = self.slots.get_index_of(key)?;
        if !usable(&self.slots[index].value) {
            return None;
        }
        self.touch(index);
        Some(&mut self.slots[index].value)
    }

    pub fn get<Q: Hash + Equivalent<K> + ?Sized>(&mut self, key: &Q) -> Option<&mut V> {
        self.get_if(key, |_| true)
    }

    /// Link an already allocated slot between the previous tail and the head.
    fn append(&mut self, i: usize) {
        let last = self.slots[self.oldest].prev;
        self.slots[last].next = i;
        self.slots[self.oldest].prev = i;
        self.slots[i].prev = last;
        self.slots[i].next = self.oldest;
    }

    fn touch(&mut self, i: usize) {
        let next = self.slots[i].next;
        if next == self.oldest {
            return;
        }
        if i == self.oldest {
            self.oldest = next;
            return;
        }
        let prev = self.slots[i].prev;
        self.slots[prev].next = next;
        self.slots[next].prev = prev;
        self.append(i);
    }

    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        use indexmap::map::Entry;
        match self.slots.entry(key) {
            Entry::Occupied(mut entry) => {
                let i = entry.index();
                let previous = std::mem::replace(&mut entry.get_mut().value, value);
                self.touch(i);
                Some(previous)
            }
            Entry::Vacant(entry) => {
                let i = entry.index();
                entry.insert(Slot {
                    prev: i,
                    next: i,
                    value,
                });
                if i != 0 {
                    self.append(i);
                }
                None
            }
        }
    }

    pub fn pop_oldest(&mut self) -> Option<(K, V)> {
        if self.slots.is_empty() {
            return None;
        }
        self.remove_index(self.oldest)
    }

    /// Visit physical slots, without changing their recency order.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.slots.iter().map(|(key, slot)| (key, &slot.value))
    }

    /// Discard expired entries without touching the relative order of survivors.
    pub fn retain(&mut self, mut keep: impl FnMut(&K, &V) -> bool) {
        // A moved last slot has already been visited when walking backwards.
        for i in (0..self.slots.len()).rev() {
            let (key, slot) = self.slots.get_index(i).expect("valid slot");
            if !keep(key, &slot.value) {
                self.remove_index(i);
            }
        }
    }

    fn remove_index(&mut self, i: usize) -> Option<(K, V)> {
        let next = self.slots[i].next;
        let prev = self.slots[i].prev;
        self.slots[prev].next = next;
        self.slots[next].prev = prev;
        if self.oldest == i {
            self.oldest = next;
        }
        let (key, slot) = self.slots.swap_remove_index(i)?;
        let old_last = self.slots.len();
        // swap_remove may have moved the last physical slot into the hole.
        // Redirect its two neighbors, including the one-element ring case.
        if i < old_last {
            if self.oldest == old_last {
                self.oldest = i;
            }
            if old_last == 1 {
                self.slots[i].prev = i;
                self.slots[i].next = i;
            } else {
                let prev = self.slots[i].prev;
                let next = self.slots[i].next;
                self.slots[prev].next = i;
                self.slots[next].prev = i;
            }
        }
        Some((key, slot.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn mixed_reads_replacements_and_evictions_match_a_reference_queue() {
        let mut map = RecencyMap::default();
        let mut order = VecDeque::<(u32, u32)>::new();
        let mut seed = 73_u32;
        for step in 0..100_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let k = (seed >> 16) % 53;
            let pos = order.iter().position(|(key, _)| *key == k);
            match seed % 8 {
                0..=2 => {
                    let prev = pos.and_then(|i| order.remove(i)).map(|(_, v)| v);
                    assert_eq!(map.insert(k, step), prev);
                    order.push_back((k, step));
                }
                3..=4 => {
                    let got = map.get(&k).map(|value| *value);
                    let prev = pos.and_then(|i| order.remove(i));
                    assert_eq!(got, prev.map(|(_, v)| v));
                    if let Some(pair) = prev {
                        order.push_back(pair);
                    }
                }
                5 => {
                    assert!(map.get_if(&k, |_| false).is_none());
                    assert_eq!(map.peek(&k), pos.map(|i| &order[i].1));
                }
                6 if step % 11 == 0 => {
                    map.retain(|key, _| key % 3 != k % 3);
                    order.retain(|(key, _)| key % 3 != k % 3);
                }
                _ => assert_eq!(map.pop_oldest(), order.pop_front()),
            }
            assert_eq!(map.len(), order.len());
            assert_eq!(map.oldest(), order.front().map(|(_, v)| v));
        }
        while let Some(pair) = order.pop_front() {
            assert_eq!(map.pop_oldest(), Some(pair));
        }
        assert!(map.pop_oldest().is_none());
        assert!(map.is_empty());
    }
}
