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

use opendal::OperationContext;
use opendal::Operator;
use opendal::services::Cos;
use opendal_layer_logging::LoggingLayer;

use crate::errors::*;

use super::http_client::new_http_transport;

pub struct COSCache;

// Implement for Tencent Cloud Object Storage
impl COSCache {
    pub fn build(bucket: &str, key_prefix: &str, endpoint: Option<&str>) -> Result<Operator> {
        let mut builder = Cos::default().bucket(bucket).root(key_prefix);

        if let Some(endpoint) = endpoint {
            builder = builder.endpoint(endpoint);
        }

        let op = Operator::new(builder)?
            .with_context(OperationContext::new().with_http_transport(new_http_transport()?))
            .layer(LoggingLayer::default());
        Ok(op)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_build_signs_requests() {
        let query = crate::cache::utils::presign_read_query_with_env(
            &[
                ("TENCENTCLOUD_SECRET_ID", Some("test-secret-id")),
                ("TENCENTCLOUD_SECRET_KEY", Some("test-secret-key")),
                ("TENCENTCLOUD_TOKEN", None),
                ("TENCENTCLOUD_SECURITY_TOKEN", None),
                ("QCLOUD_SECRET_TOKEN", None),
            ],
            || COSCache::build("test-bucket", "prefix", Some("https://cos.example.com")),
        );
        assert!(query.contains("q-signature="), "{query}");
    }
}
