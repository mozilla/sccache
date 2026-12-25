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
use opendal::services::Oss;
use opendal_layer_logging::LoggingLayer;

use crate::errors::*;

use super::http_client::new_http_transport;

pub struct OSSCache;

// Implement the Object Storage Service for Alibaba cloud
impl OSSCache {
    pub fn build(
        bucket: &str,
        key_prefix: &str,
        endpoint: Option<&str>,
        no_credentials: bool,
    ) -> Result<Operator> {
        let mut builder = Oss::default().bucket(bucket).root(key_prefix);

        if let Some(endpoint) = endpoint {
            builder = builder.endpoint(endpoint);
        }

        if no_credentials {
            // Allow anonymous access to OSS so that OpenDAL will not
            // throw error when no credentials are provided.
            builder = builder.skip_signature();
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
                ("ALIBABA_CLOUD_ACCESS_KEY_ID", Some("test-access-key-id")),
                (
                    "ALIBABA_CLOUD_ACCESS_KEY_SECRET",
                    Some("test-access-key-secret"),
                ),
                ("ALIBABA_CLOUD_SECURITY_TOKEN", None),
                ("OSS_ACCESS_KEY_ID", None),
                ("OSS_ACCESS_KEY_SECRET", None),
                ("OSS_SESSION_TOKEN", None),
            ],
            || {
                OSSCache::build(
                    "test-bucket",
                    "prefix",
                    Some("https://oss-cn-beijing.aliyuncs.com"),
                    false,
                )
            },
        );
        assert!(query.contains("Signature="), "{query}");
    }
}
