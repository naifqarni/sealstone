//! In-memory [`NodeStore`](crate::NodeStore), for tests and tools.

use std::collections::HashMap;

use sealstone_core::crypto::Hash;

use crate::{Error, NodeId, NodeStore};

#[derive(Default, Debug, Clone)]
pub struct MemStore {
    nodes: HashMap<NodeId, Hash>,
    /// Number of node reads served, to check the O(log n) bound in tests.
    pub reads: usize,
}

impl MemStore {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

impl NodeStore for MemStore {
    async fn get_nodes(&mut self, ids: &[NodeId]) -> Result<Vec<Hash>, Error> {
        self.reads += ids.len();
        ids.iter()
            .map(|id| self.nodes.get(id).copied().ok_or(Error::MissingNode(*id)))
            .collect()
    }
    async fn put_nodes(&mut self, nodes: &[(NodeId, Hash)]) -> Result<(), Error> {
        for (id, h) in nodes {
            // Complete nodes are immutable: rewriting one with a different
            // value would mean two different histories.
            if let Some(old) = self.nodes.insert(*id, *h) {
                if old != *h {
                    return Err(Error::Storage(format!(
                        "node {id:?} rewritten with a different hash"
                    )));
                }
            }
        }
        Ok(())
    }
}
