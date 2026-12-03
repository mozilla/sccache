use cfg_aliases::cfg_aliases;

fn main() {
    cfg_aliases! {
        // HTTP-based remote cache backends (excludes memcached and redis)
        any_http_remote: {
            any(
                feature = "azure",
                feature = "gcs",
                feature = "gha",
                feature = "s3",
                feature = "webdav",
                feature = "oss",
                feature = "cos"
            )
        },
        // All remote cache backends
        any_cache_remote: {
            any(
                any_http_remote,
                feature = "memcached",
                feature = "redis"
            )
        },
        // Distributed compilation features
        any_dist: {
            any(
                feature = "dist-client",
                feature = "dist-server"
            )
        },
        vendored_cert_store: {
            all(
                feature = "vendored-cert-store",
                feature = "reqwest",
                // rustls-platform-verifier's Android backend intentionally has no
                // `new_with_extra_roots`; adding roots there makes reqwest fail at build time.
                not(target_os = "android")
            )
        }
    }
}
