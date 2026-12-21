//! A private copy of the app's data for each flagged client.
//!
//! Writes from a flagged client never reach the app. Without this, that shows:
//! an attacker creates an order, gets `201 {"id": 4821}`, asks for order 4821
//! and gets a 404. Here the swallowed write is kept for that client alone, so
//! `GET /api/orders/4821` returns it and the order list includes it. Nobody
//! else ever sees it; it lives in memory, a bounded number of items per client,
//! and is gone when Sinkmire restarts.

use crate::util::J;
use std::collections::HashMap;
use std::sync::Mutex;

const MAX_CLIENTS: usize = 2_000;
const MAX_ITEMS: usize = 100;

#[derive(Clone, Debug)]
pub struct Item {
    pub collection: String,
    pub id: String,
    pub obj: J,
    pub deleted: bool,
}

#[derive(Default)]
pub struct Worlds {
    map: Mutex<HashMap<String, Vec<Item>>>,
}

/// `/api/orders/` and `/api/orders?x=1` are the same collection.
pub fn clean(path: &str) -> String {
    let p = path.split(['?', '#']).next().unwrap_or("/");
    let p = p.trim_end_matches('/');
    if p.is_empty() { "/".into() } else { p.to_string() }
}

/// `/api/orders/4821` -> (`/api/orders`, `4821`)
pub fn split_item(path: &str) -> Option<(String, String)> {
    let p = clean(path);
    let (coll, id) = p.rsplit_once('/')?;
    (!coll.is_empty() && !id.is_empty()).then(|| (coll.to_string(), id.to_string()))
}

/// The id in a create response: `id`, `_id` or `uuid`, at the top or inside
/// `data` / `item` / `result`.
pub fn find_id(v: &J) -> Option<String> {
    for key in ["id", "_id", "uuid"] {
        if let Some(t) = v.get(key).and_then(J::text) {
            return Some(t);
        }
    }
    for wrap in ["data", "item", "result", "record"] {
        if let Some(inner @ J::O(_)) = v.get(wrap) {
            if let Some(t) = find_id(inner) {
                return Some(t);
            }
        }
    }
    None
}

/// The object a create made: what the client sent, overlaid with what the app
/// answered (its id, timestamps, status).
pub fn created_object(request: &J, reply: &J, id: &str) -> J {
    let mut obj = match request {
        J::O(_) => request.clone(),
        _ => J::O(Vec::new()),
    };
    let inner = ["data", "item", "result", "record"].iter().find_map(|k| match reply.get(k) {
        Some(o @ J::O(_)) => Some(o),
        _ => None,
    });
    if let J::O(kv) = inner.unwrap_or(reply) {
        for (k, v) in kv {
            obj.set(k, v.clone());
        }
    }
    if find_id(&obj).is_none() {
        obj.set("id", id.parse::<i64>().map(J::N).unwrap_or_else(|_| J::S(id.to_string())));
    }
    obj
}

/// Add items to a list response: a bare array, or the first array under
/// `data` / `items` / `results` / the collection's own name. Counters next to
/// it (`total`, `count`) go up by as many.
pub fn extend_list(list: &mut J, items: &[J], collection: &str) -> bool {
    if items.is_empty() {
        return false;
    }
    if let J::A(a) = list {
        a.extend(items.iter().cloned());
        return true;
    }
    let name = collection.rsplit('/').next().unwrap_or("");
    let J::O(kv) = list else { return false };
    let Some(pos) = kv.iter().position(|(k, v)| matches!(v, J::A(_)) && (["data", "items", "results", "records"].contains(&k.as_str()) || k == name)) else {
        return false;
    };
    if let J::A(a) = &mut kv[pos].1 {
        a.extend(items.iter().cloned());
    }
    for (k, v) in kv.iter_mut() {
        if let ("total" | "count" | "total_count" | "totalCount", J::N(n)) = (k.as_str(), &v) {
            *v = J::N(n + items.len() as i64);
        }
    }
    true
}

impl Worlds {
    pub fn has(&self, sid: &str) -> bool {
        self.map.lock().unwrap().get(sid).is_some_and(|v| !v.is_empty())
    }

    pub fn add(&self, sid: &str, item: Item) {
        let mut m = self.map.lock().unwrap();
        if m.len() >= MAX_CLIENTS && !m.contains_key(sid) {
            // drop someone's world rather than grow without bound
            if let Some(k) = m.keys().next().cloned() {
                m.remove(&k);
            }
        }
        let v = m.entry(sid.to_string()).or_default();
        if v.len() >= MAX_ITEMS {
            v.remove(0);
        }
        v.push(item);
    }

    pub fn item(&self, sid: &str, path: &str) -> Option<Item> {
        let (coll, id) = split_item(path)?;
        self.map.lock().unwrap().get(sid)?.iter().rev().find(|i| i.collection == coll && i.id == id).cloned()
    }

    /// Change an item this client made: merge (`PATCH`), replace (`PUT`) or delete.
    pub fn change(&self, sid: &str, path: &str, method: &str, body: Option<&J>) -> Option<Item> {
        let (coll, id) = split_item(path)?;
        let mut m = self.map.lock().unwrap();
        let it = m.get_mut(sid)?.iter_mut().rev().find(|i| i.collection == coll && i.id == id && !i.deleted)?;
        match (method, body) {
            ("DELETE", _) => it.deleted = true,
            ("PUT", Some(b @ J::O(_))) => {
                let id_val = it.obj.get("id").cloned();
                it.obj = b.clone();
                if let Some(v) = id_val {
                    it.obj.set("id", v);
                }
            }
            (_, Some(J::O(kv))) => {
                for (k, v) in kv {
                    if k != "id" {
                        it.obj.set(k, v.clone());
                    }
                }
            }
            _ => {}
        }
        Some(it.clone())
    }

    pub fn list(&self, sid: &str, path: &str) -> Vec<J> {
        let coll = clean(path);
        self.map.lock().unwrap().get(sid).map(|v| v.iter().filter(|i| i.collection == coll && !i.deleted).map(|i| i.obj.clone()).collect()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_read_list_update_delete() {
        let w = Worlds::default();
        let req = J::parse(r#"{"product":"mug","qty":2}"#).unwrap();
        let reply = J::parse(r#"{"ok":true,"data":{"id":4821,"status":"pending"}}"#).unwrap();
        let id = find_id(&reply).unwrap();
        assert_eq!(id, "4821");
        w.add("s1", Item { collection: "/api/orders".into(), id: id.clone(), obj: created_object(&req, &reply, &id), deleted: false });
        assert!(w.has("s1") && !w.has("s2"));
        let got = w.item("s1", "/api/orders/4821/").unwrap();
        assert_eq!(got.obj.get("product").and_then(J::text).as_deref(), Some("mug"));
        assert_eq!(got.obj.get("status").and_then(J::text).as_deref(), Some("pending"));
        assert!(w.item("s2", "/api/orders/4821").is_none(), "other clients never see it");

        let mut list = J::parse(r#"{"data":[{"id":1}],"total":1}"#).unwrap();
        assert!(extend_list(&mut list, &w.list("s1", "/api/orders?page=1"), "/api/orders"));
        assert_eq!(list.get("total"), Some(&J::N(2)));

        let patch = J::parse(r#"{"qty":5,"id":1}"#).unwrap();
        let changed = w.change("s1", "/api/orders/4821", "PATCH", Some(&patch)).unwrap();
        assert_eq!(changed.obj.get("qty"), Some(&J::N(5)));
        assert_eq!(changed.obj.get("id"), Some(&J::N(4821)));
        w.change("s1", "/api/orders/4821", "DELETE", None).unwrap();
        assert!(w.list("s1", "/api/orders").is_empty());
        assert!(w.item("s1", "/api/orders/4821").unwrap().deleted);
    }

    #[test]
    fn bare_arrays_and_bounds() {
        let w = Worlds::default();
        for i in 0..150 {
            w.add("s", Item { collection: "/c".into(), id: i.to_string(), obj: J::O(vec![("id".into(), J::N(i))]), deleted: false });
        }
        assert_eq!(w.list("s", "/c").len(), MAX_ITEMS);
        let mut arr = J::A(vec![]);
        assert!(extend_list(&mut arr, &w.list("s", "/c"), "/c"));
        let mut other = J::parse(r#"{"message":"hi"}"#).unwrap();
        assert!(!extend_list(&mut other, &w.list("s", "/c"), "/c"));
    }
}
