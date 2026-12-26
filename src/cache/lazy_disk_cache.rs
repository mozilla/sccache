// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::cache::CacheMode;
use crate::errors::*;
use crate::lru_disk_cache::LruDiskCache;
use std::ffi::OsString;
use std::path::Path;

pub enum LazyDiskCache {
    Uninit {
        root: OsString,
        max_size: u64,
        rw_mode: CacheMode,
    },
    Init(LruDiskCache),
}

impl LazyDiskCache {
    pub fn get_or_init(&mut self) -> Result<&mut LruDiskCache> {
        match self {
            LazyDiskCache::Uninit {
                root,
                max_size,
                rw_mode,
            } => {
                *self = LazyDiskCache::Init(match rw_mode {
                    CacheMode::ReadOnly => LruDiskCache::open_index_only(&root)?,
                    CacheMode::ReadWrite => LruDiskCache::new(&root, *max_size)?,
                });
                self.get_or_init()
            }
            LazyDiskCache::Init(d) => Ok(d),
        }
    }

    pub fn get(&mut self) -> Option<&mut LruDiskCache> {
        match self {
            LazyDiskCache::Uninit { .. } => None,
            LazyDiskCache::Init(d) => Some(d),
        }
    }

    pub fn path(&self) -> &Path {
        match self {
            LazyDiskCache::Uninit { root, .. } => root.as_ref(),
            LazyDiskCache::Init(d) => d.path(),
        }
    }
}
