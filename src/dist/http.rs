// Copyright 2016 Mozilla Foundation
//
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
#[cfg(feature = "dist-client")]
pub use self::client::Client;
#[cfg(feature = "dist-server")]
pub use self::server::Server;
#[cfg(feature = "dist-server")]
pub use self::server::{
    ClientAuthCheck, ClientVisibleMsg, HEARTBEAT_TIMEOUT, Scheduler, ServerAuthCheck,
};

mod common {
    use reqwest::header;
    use serde::{Deserialize, Serialize};
    #[cfg(feature = "dist-server")]
    use {crate::util::BASE64_URL_SAFE_ENGINE, base64::Engine, std::collections::HashMap};

    use crate::dist;
    use crate::errors::*;

    // Note that content-length is necessary due to https://github.com/tiny-http/tiny-http/issues/147
    pub trait ReqwestRequestBuilderExt: Sized {
        fn bincode<T: serde::Serialize + ?Sized>(self, bincode: &T) -> Result<Self>;
        fn bytes(self, bytes: Vec<u8>) -> Self;
    }
    impl ReqwestRequestBuilderExt for reqwest::blocking::RequestBuilder {
        fn bincode<T: serde::Serialize + ?Sized>(self, bincode: &T) -> Result<Self> {
            let bytes =
                bincode::serialize(bincode).context("Failed to serialize body to bincode")?;
            Ok(self.bytes(bytes))
        }
        fn bytes(self, bytes: Vec<u8>) -> Self {
            self.header(
                header::CONTENT_TYPE,
                mime::APPLICATION_OCTET_STREAM.to_string(),
            )
            .header(header::CONTENT_LENGTH, bytes.len())
            .body(bytes)
        }
    }
    impl ReqwestRequestBuilderExt for reqwest::RequestBuilder {
        fn bincode<T: serde::Serialize + ?Sized>(self, bincode: &T) -> Result<Self> {
            let bytes =
                bincode::serialize(bincode).context("Failed to serialize body to bincode")?;
            Ok(self.bytes(bytes))
        }
        fn bytes(self, bytes: Vec<u8>) -> Self {
            self.header(
                header::CONTENT_TYPE,
                mime::APPLICATION_OCTET_STREAM.to_string(),
            )
            .header(header::CONTENT_LENGTH, bytes.len())
            .body(bytes)
        }
    }

    #[cfg(feature = "dist-client")]
    pub async fn bincode_req_fut<T: serde::de::DeserializeOwned + 'static>(
        req: reqwest::RequestBuilder,
    ) -> Result<T> {
        // Work around tiny_http issue #151 by disabling HTTP pipeline with
        // `Connection: close`.
        let res = req.header(header::CONNECTION, "close").send().await?;

        let status = res.status();
        let bytes = res.bytes().await?;
        if !status.is_success() {
            let errmsg = format!(
                "Error {}: {}",
                status.as_u16(),
                String::from_utf8_lossy(&bytes)
            );
            if status.is_client_error() {
                anyhow::bail!(HttpClientError(errmsg));
            } else {
                anyhow::bail!(errmsg);
            }
        } else {
            Ok(bincode::deserialize(&bytes)?)
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub enum AllocJobHttpResponse {
        Success {
            job_alloc: dist::JobAlloc,
            need_toolchain: bool,
            cert_digest: Vec<u8>,
        },
        Fail {
            msg: String,
        },
    }
    impl AllocJobHttpResponse {
        #[cfg(feature = "dist-server")]
        pub fn from_alloc_job_result(
            res: dist::AllocJobResult,
            certs: &HashMap<dist::ServerId, (Vec<u8>, Vec<u8>)>,
        ) -> Self {
            match res {
                dist::AllocJobResult::Success {
                    job_alloc,
                    need_toolchain,
                } => {
                    if let Some((digest, _)) = certs.get(&job_alloc.server_id) {
                        AllocJobHttpResponse::Success {
                            job_alloc,
                            need_toolchain,
                            cert_digest: digest.to_owned(),
                        }
                    } else {
                        AllocJobHttpResponse::Fail {
                            msg: format!(
                                "missing certificates for server {}",
                                job_alloc.server_id.addr()
                            ),
                        }
                    }
                }
                dist::AllocJobResult::Fail { msg } => AllocJobHttpResponse::Fail { msg },
            }
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct ServerCertificateHttpResponse {
        pub cert_digest: Vec<u8>,
        pub cert_pem: Vec<u8>,
    }

    #[cfg(feature = "dist-server")]
    #[derive(Clone, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct HeartbeatServerHttpRequest {
        pub jwt_key: Vec<u8>,
        pub num_cpus: usize,
        pub server_nonce: dist::ServerNonce,
        pub cert_digest: Vec<u8>,
        pub cert_pem: Vec<u8>,
    }

    #[cfg(feature = "dist-server")]
    impl std::fmt::Debug for HeartbeatServerHttpRequest {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("HeartbeatServerHttpRequest")
                .field("jwt_key", &BASE64_URL_SAFE_ENGINE.encode(&self.jwt_key))
                .field("num_cpus", &self.num_cpus)
                .field("server_nonce", &self.server_nonce)
                .field(
                    "cert_digest",
                    &BASE64_URL_SAFE_ENGINE.encode(&self.cert_digest),
                )
                .finish()
        }
    }
    #[derive(Clone, Debug, Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RunJobHttpRequest {
        pub command: dist::CompileCommand,
        pub outputs: Vec<String>,
    }
}

pub mod urls {
    use crate::dist::{JobId, ServerId};

    pub fn scheduler_alloc_job(scheduler_url: &reqwest::Url) -> reqwest::Url {
        scheduler_url
            .join("/api/v1/scheduler/alloc_job")
            .expect("failed to create alloc job url")
    }
    pub fn scheduler_server_certificate(
        scheduler_url: &reqwest::Url,
        server_id: ServerId,
    ) -> reqwest::Url {
        scheduler_url
            .join(&format!(
                "/api/v1/scheduler/server_certificate/{}",
                server_id.addr()
            ))
            .expect("failed to create server certificate url")
    }
    pub fn scheduler_heartbeat_server(scheduler_url: &reqwest::Url) -> reqwest::Url {
        scheduler_url
            .join("/api/v1/scheduler/heartbeat_server")
            .expect("failed to create heartbeat url")
    }
    pub fn scheduler_job_state(scheduler_url: &reqwest::Url, job_id: JobId) -> reqwest::Url {
        scheduler_url
            .join(&format!("/api/v1/scheduler/job_state/{}", job_id))
            .expect("failed to create job state url")
    }
    pub fn scheduler_status(scheduler_url: &reqwest::Url) -> reqwest::Url {
        scheduler_url
            .join("/api/v1/scheduler/status")
            .expect("failed to create alloc job url")
    }

    pub fn server_assign_job(server_id: ServerId, job_id: JobId) -> reqwest::Url {
        let url = format!(
            "https://{}/api/v1/distserver/assign_job/{}",
            server_id.addr(),
            job_id
        );
        reqwest::Url::parse(&url).expect("failed to create assign job url")
    }
    pub fn server_submit_toolchain(server_id: ServerId, job_id: JobId) -> reqwest::Url {
        let url = format!(
            "https://{}/api/v1/distserver/submit_toolchain/{}",
            server_id.addr(),
            job_id
        );
        reqwest::Url::parse(&url).expect("failed to create submit toolchain url")
    }
    pub fn server_run_job(server_id: ServerId, job_id: JobId) -> reqwest::Url {
        let url = format!(
            "https://{}/api/v1/distserver/run_job/{}",
            server_id.addr(),
            job_id
        );
        reqwest::Url::parse(&url).expect("failed to create run job url")
    }
}

#[cfg(feature = "dist-server")]
mod server {
    use crate::util::{new_reqwest_blocking_builder, new_reqwest_blocking_client, num_cpus};
    use bincode::Options;
    use byteorder::{BigEndian, ReadBytesExt};
    use flate2::read::ZlibDecoder as ZlibReadDecoder;
    use rand::{RngCore, rngs::OsRng};
    use rouille::accept;
    use serde::{Deserialize, Serialize};
    use std::collections::HashMap;
    use std::convert::Infallible;
    use std::env;
    #[cfg(target_os = "linux")]
    use std::fs;
    use std::io::Read;
    use std::net::SocketAddr;
    use std::result::Result as StdResult;
    use std::sync::atomic;
    use std::sync::{Arc, LazyLock, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::common::{
        AllocJobHttpResponse, HeartbeatServerHttpRequest, ReqwestRequestBuilderExt,
        RunJobHttpRequest, ServerCertificateHttpResponse,
    };
    use super::urls;
    use crate::dist::{
        self, AllocJobResult, AssignJobResult, HeartbeatServerResult, InputsReader, JobAuthorizer,
        JobId, JobState, RunJobResult, SchedulerStatusResult, ServerId, ServerNonce,
        SubmitToolchainResult, Toolchain, ToolchainReader, UpdateJobStateResult,
    };
    use crate::errors::*;

    const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);
    const HEARTBEAT_ERROR_INTERVAL: Duration = Duration::from_secs(10);
    pub const HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(90);
    // Toolchains and job inputs are streamed separately, so the bincode part of a request only
    // holds things like a compile command or a heartbeat, and this is plenty.
    const MAX_BINCODE_REQUEST_SIZE: u64 = 16 * 1024 * 1024;

    // The encoding of `bincode::deserialize_from`, but bounded: without a limit, bincode
    // allocates whatever a length prefix asks for before reading the data, so a few bytes from
    // a client could abort the process.
    fn bincode_deserialize_from<R, O>(reader: R) -> bincode::Result<O>
    where
        R: Read,
        O: serde::de::DeserializeOwned,
    {
        bincode::DefaultOptions::new()
            .with_fixint_encoding()
            .allow_trailing_bytes()
            .with_limit(MAX_BINCODE_REQUEST_SIZE)
            .deserialize_from(reader)
    }

    #[test]
    fn test_bincode_deserialize_from_limit() {
        let toolchain = Toolchain {
            archive_id: crate::util::Digest::reader_sync(&b"toolchain"[..]).unwrap(),
        };
        let body = bincode::serialize(&toolchain).unwrap();
        assert_eq!(
            bincode_deserialize_from::<_, Toolchain>(&body[..]).unwrap(),
            toolchain
        );

        let body = bincode::serialize(&(1u64 << 62)).unwrap();
        match *bincode_deserialize_from::<_, Toolchain>(&body[..]).unwrap_err() {
            bincode::ErrorKind::SizeLimit => (),
            e => panic!("unexpected error: {}", e),
        }
    }

    const LOAD_AWARE_CPU_PERCENT_ENV: &str = "SCCACHE_DIST_MAX_HOST_CPU_PERCENT";
    const LOAD_AWARE_REENABLE_SECONDS_ENV: &str = "SCCACHE_DIST_REENABLE_AFTER_SECONDS";
    const LOAD_AWARE_INITIAL_SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

    struct LoadAwareCapacity {
        threshold_percent: f64,
        reenable_after: Duration,
        normal_cpus: usize,
        previous_cpu_times: Option<(u64, u64)>,
        unavailable: bool,
        below_since: Option<Instant>,
    }

    impl LoadAwareCapacity {
        fn from_env() -> Result<Option<Self>> {
            let Some(raw) = env::var_os(LOAD_AWARE_CPU_PERCENT_ENV) else {
                return Ok(None);
            };
            if !cfg!(target_os = "linux") {
                return Err(anyhow!(
                    "{LOAD_AWARE_CPU_PERCENT_ENV} is supported only on Linux"
                ));
            }
            let raw = raw
                .into_string()
                .map_err(|_| anyhow!("{LOAD_AWARE_CPU_PERCENT_ENV} is not valid UTF-8"))?;
            let threshold_percent = raw
                .parse::<f64>()
                .map_err(|e| anyhow!("invalid {LOAD_AWARE_CPU_PERCENT_ENV}={raw:?}: {e}"))?;
            if !threshold_percent.is_finite() || !(0.0..=100.0).contains(&threshold_percent) {
                return Err(anyhow!("{LOAD_AWARE_CPU_PERCENT_ENV} must be in 0..=100"));
            }
            let reenable_seconds = match env::var(LOAD_AWARE_REENABLE_SECONDS_ENV) {
                Ok(raw) => raw.parse::<u64>().map_err(|e| {
                    anyhow!("invalid {LOAD_AWARE_REENABLE_SECONDS_ENV}={raw:?}: {e}")
                })?,
                Err(env::VarError::NotPresent) => 300,
                Err(e) => {
                    return Err(anyhow!(
                        "could not read {LOAD_AWARE_REENABLE_SECONDS_ENV}: {e}"
                    ));
                }
            };
            let previous_cpu_times = read_linux_cpu_times().ok_or_else(|| {
                anyhow!("failed to read /proc/stat for load-aware worker capacity")
            })?;
            Ok(Some(Self {
                threshold_percent,
                reenable_after: Duration::from_secs(reenable_seconds),
                normal_cpus: num_cpus(),
                previous_cpu_times: Some(previous_cpu_times),
                unavailable: false,
                below_since: None,
            }))
        }

        fn sample_initial_host_load(&mut self) {
            // Measure before the HTTP server and heartbeat thread start doing their
            // own work, so startup CPU cannot be mistaken for external host load.
            thread::sleep(LOAD_AWARE_INITIAL_SAMPLE_INTERVAL);
            if let Some(busy_percent) = self.sample_cpu_busy_percent() {
                self.advertised_cpus_for_sample(0, false, busy_percent, Instant::now());
            }
        }

        fn advertised_cpus(
            &mut self,
            running_jobs: &atomic::AtomicUsize,
            job_activity: &atomic::AtomicBool,
        ) -> usize {
            // Clear activity from the interval we are about to sample, then bracket
            // the /proc/stat read with live-job/activity snapshots. Activity that
            // begins after the final load remains set for the next heartbeat.
            let had_job_activity = job_activity.swap(false, atomic::Ordering::SeqCst);
            let running_before = running_jobs.load(atomic::Ordering::SeqCst);
            let Some(busy_percent) = self.sample_cpu_busy_percent() else {
                // A later successful sample can span this unknown interval. Preserve
                // any sccache-owned activity so that wider delta is not mistaken for
                // external host load.
                if had_job_activity || running_before != 0 {
                    job_activity.store(true, atomic::Ordering::SeqCst);
                }
                if self.unavailable {
                    // Recovery requires a continuous sequence of known-low samples.
                    self.below_since = None;
                }
                return self.current_capacity();
            };
            let running_after = running_jobs.load(atomic::Ordering::SeqCst);
            let activity_during_sample = job_activity.load(atomic::Ordering::SeqCst);
            self.advertised_cpus_for_sample(
                running_before.max(running_after),
                had_job_activity || activity_during_sample,
                busy_percent,
                Instant::now(),
            )
        }

        fn advertised_cpus_for_sample(
            &mut self,
            running_jobs: usize,
            had_job_activity: bool,
            busy_percent: f64,
            now: Instant,
        ) -> usize {
            if running_jobs != 0 || had_job_activity {
                if self.unavailable {
                    self.below_since = None;
                }
                return self.current_capacity();
            }

            if self.unavailable {
                if busy_percent <= self.threshold_percent {
                    let below_since = self.below_since.get_or_insert(now);
                    if now.duration_since(*below_since) >= self.reenable_after {
                        self.unavailable = false;
                        self.below_since = None;
                        info!(
                            "Host CPU remained at or below {:.1}% for {:?}; restoring {} advertised CPUs",
                            self.threshold_percent, self.reenable_after, self.normal_cpus
                        );
                    }
                } else {
                    self.below_since = None;
                }
            } else if running_jobs == 0 && busy_percent > self.threshold_percent {
                self.unavailable = true;
                self.below_since = None;
                info!(
                    "Host CPU busy {:.1}% exceeds {:.1}% with no running distributed jobs; advertising zero CPUs",
                    busy_percent, self.threshold_percent
                );
            }
            self.current_capacity()
        }

        fn sample_cpu_busy_percent(&mut self) -> Option<f64> {
            let current = read_linux_cpu_times()?;
            let previous = self.previous_cpu_times.replace(current)?;
            let total = current.0.saturating_sub(previous.0);
            let idle = current.1.saturating_sub(previous.1);
            (total != 0).then(|| 100.0 * total.saturating_sub(idle) as f64 / total as f64)
        }

        fn current_capacity(&self) -> usize {
            if self.unavailable {
                0
            } else {
                self.normal_cpus
            }
        }
    }

    #[test]
    fn load_aware_capacity_only_yields_to_external_load_when_idle() {
        let now = Instant::now();
        let mut state = LoadAwareCapacity {
            threshold_percent: 50.0,
            reenable_after: Duration::from_secs(5),
            normal_cpus: 8,
            previous_cpu_times: None,
            unavailable: false,
            below_since: None,
        };

        assert_eq!(state.advertised_cpus_for_sample(1, false, 90.0, now), 8);
        assert_eq!(state.advertised_cpus_for_sample(0, false, 90.0, now), 0);
    }

    #[test]
    fn load_aware_capacity_recovers_at_threshold_boundary() {
        let now = Instant::now();
        let mut state = LoadAwareCapacity {
            threshold_percent: 0.0,
            reenable_after: Duration::ZERO,
            normal_cpus: 8,
            previous_cpu_times: None,
            unavailable: true,
            below_since: None,
        };

        assert_eq!(state.advertised_cpus_for_sample(0, false, 0.0, now), 8);
    }

    #[test]
    fn load_aware_capacity_requires_sustained_recovery() {
        let start = Instant::now();
        let mut state = LoadAwareCapacity {
            threshold_percent: 50.0,
            reenable_after: Duration::from_secs(5),
            normal_cpus: 8,
            previous_cpu_times: None,
            unavailable: true,
            below_since: None,
        };

        assert_eq!(state.advertised_cpus_for_sample(0, false, 20.0, start), 0);
        assert_eq!(
            state.advertised_cpus_for_sample(0, false, 20.0, start + Duration::from_secs(4)),
            0
        );
        assert_eq!(
            state.advertised_cpus_for_sample(0, false, 20.0, start + Duration::from_secs(5)),
            8
        );
    }

    #[cfg(target_os = "linux")]
    fn parse_linux_cpu_times(stat: &str) -> Option<(u64, u64)> {
        let mut fields = stat.lines().next()?.split_whitespace();
        (fields.next()? == "cpu").then_some(())?;
        let values = fields
            .take(8)
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()
            .ok()?;
        (values.len() == 8).then_some(())?;
        Some((values.iter().sum(), values[3].saturating_add(values[4])))
    }

    #[cfg(target_os = "linux")]
    fn read_linux_cpu_times() -> Option<(u64, u64)> {
        parse_linux_cpu_times(&fs::read_to_string("/proc/stat").ok()?)
    }

    #[cfg(not(target_os = "linux"))]
    fn read_linux_cpu_times() -> Option<(u64, u64)> {
        None
    }

    #[test]
    #[serial_test::serial]
    fn load_aware_capacity_env_configuration() {
        unsafe {
            env::remove_var(LOAD_AWARE_CPU_PERCENT_ENV);
            env::remove_var(LOAD_AWARE_REENABLE_SECONDS_ENV);
        }
        assert!(LoadAwareCapacity::from_env().unwrap().is_none());

        unsafe {
            env::set_var(LOAD_AWARE_CPU_PERCENT_ENV, "50");
        }
        let configured = LoadAwareCapacity::from_env();
        if cfg!(target_os = "linux") {
            let configured = configured.unwrap().unwrap();
            assert_eq!(configured.threshold_percent, 50.0);
            assert_eq!(configured.reenable_after, Duration::from_secs(300));
            assert!(configured.previous_cpu_times.is_some());
        } else {
            assert!(configured.is_err());
        }

        if cfg!(target_os = "linux") {
            unsafe {
                env::set_var(LOAD_AWARE_REENABLE_SECONDS_ENV, "7");
            }
            let configured = LoadAwareCapacity::from_env().unwrap().unwrap();
            assert_eq!(configured.reenable_after, Duration::from_secs(7));

            unsafe {
                env::set_var(LOAD_AWARE_CPU_PERCENT_ENV, "not-a-number");
            }
            assert!(LoadAwareCapacity::from_env().is_err());

            unsafe {
                env::set_var(LOAD_AWARE_CPU_PERCENT_ENV, "101");
            }
            assert!(LoadAwareCapacity::from_env().is_err());

            unsafe {
                env::set_var(LOAD_AWARE_CPU_PERCENT_ENV, "50");
                env::set_var(LOAD_AWARE_REENABLE_SECONDS_ENV, "not-a-number");
            }
            assert!(LoadAwareCapacity::from_env().is_err());
        }

        unsafe {
            env::remove_var(LOAD_AWARE_CPU_PERCENT_ENV);
            env::remove_var(LOAD_AWARE_REENABLE_SECONDS_ENV);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial]
    fn load_aware_capacity_rejects_non_utf8_environment() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        unsafe {
            env::set_var(LOAD_AWARE_CPU_PERCENT_ENV, OsString::from_vec(vec![0xff]));
        }
        assert!(LoadAwareCapacity::from_env().is_err());

        unsafe {
            env::set_var(LOAD_AWARE_CPU_PERCENT_ENV, "50");
            env::set_var(
                LOAD_AWARE_REENABLE_SECONDS_ENV,
                OsString::from_vec(vec![0xff]),
            );
        }
        assert!(LoadAwareCapacity::from_env().is_err());

        unsafe {
            env::remove_var(LOAD_AWARE_CPU_PERCENT_ENV);
            env::remove_var(LOAD_AWARE_REENABLE_SECONDS_ENV);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_cpu_time_parser_and_sampling() {
        assert_eq!(
            parse_linux_cpu_times("cpu 1 2 3 4 5 6 7 8\n"),
            Some((36, 9))
        );
        assert_eq!(parse_linux_cpu_times(""), None);
        assert_eq!(parse_linux_cpu_times("intr 1 2 3 4 5 6 7 8\n"), None);
        assert_eq!(parse_linux_cpu_times("cpu 1 2 nope 4 5 6 7 8\n"), None);
        assert_eq!(parse_linux_cpu_times("cpu 1 2 3\n"), None);
        assert!(read_linux_cpu_times().is_some());

        let mut state = LoadAwareCapacity {
            threshold_percent: 100.0,
            reenable_after: Duration::ZERO,
            normal_cpus: 8,
            previous_cpu_times: Some((0, 0)),
            unavailable: false,
            below_since: None,
        };
        let running_jobs = atomic::AtomicUsize::new(1);
        let job_activity = atomic::AtomicBool::new(false);
        assert_eq!(state.advertised_cpus(&running_jobs, &job_activity), 8);
    }

    #[test]
    fn load_aware_capacity_breaks_recovery_on_missing_sample() {
        let now = Instant::now();
        let mut state = LoadAwareCapacity {
            threshold_percent: 50.0,
            reenable_after: Duration::from_secs(5),
            normal_cpus: 8,
            previous_cpu_times: None,
            unavailable: true,
            below_since: Some(now),
        };
        let running_jobs = atomic::AtomicUsize::new(0);
        let job_activity = atomic::AtomicBool::new(true);

        assert_eq!(state.advertised_cpus(&running_jobs, &job_activity), 0);
        assert!(state.below_since.is_none());
        assert!(job_activity.load(atomic::Ordering::SeqCst));
    }

    #[test]
    fn load_aware_capacity_ignores_sccache_owned_cpu_intervals() {
        let start = Instant::now();
        let mut state = LoadAwareCapacity {
            threshold_percent: 50.0,
            reenable_after: Duration::from_secs(5),
            normal_cpus: 8,
            previous_cpu_times: None,
            unavailable: false,
            below_since: None,
        };

        // A hot interval containing our own work must not make the worker yield.
        assert_eq!(state.advertised_cpus_for_sample(0, true, 90.0, start), 8);
        assert!(!state.unavailable);

        // Nor may our own work count toward a sustained recovery window.
        state.unavailable = true;
        state.below_since = Some(start);
        assert_eq!(
            state.advertised_cpus_for_sample(0, true, 10.0, start + Duration::from_secs(6)),
            0
        );
        assert!(state.below_since.is_none());
    }

    #[test]
    fn load_aware_capacity_resets_recovery_window_when_load_returns() {
        let start = Instant::now();
        let mut state = LoadAwareCapacity {
            threshold_percent: 50.0,
            reenable_after: Duration::from_secs(5),
            normal_cpus: 8,
            previous_cpu_times: None,
            unavailable: true,
            below_since: Some(start),
        };
        assert_eq!(
            state.advertised_cpus_for_sample(0, false, 90.0, start + Duration::from_secs(2)),
            0
        );
        assert!(state.below_since.is_none());
    }

    #[test]
    fn running_job_guard_tracks_active_jobs_and_activity() {
        let running = Arc::new(atomic::AtomicUsize::new(0));
        let activity = Arc::new(atomic::AtomicBool::new(false));
        {
            let _guard = RunningJobGuard::new(&running, &activity);
            assert_eq!(running.load(atomic::Ordering::SeqCst), 1);
            assert!(activity.swap(false, atomic::Ordering::SeqCst));
        }
        assert_eq!(running.load(atomic::Ordering::SeqCst), 0);
        assert!(activity.load(atomic::Ordering::SeqCst));
    }

    struct RunningJobGuard {
        counter: Arc<atomic::AtomicUsize>,
        activity: Arc<atomic::AtomicBool>,
    }

    impl RunningJobGuard {
        fn new(counter: &Arc<atomic::AtomicUsize>, activity: &Arc<atomic::AtomicBool>) -> Self {
            counter.fetch_add(1, atomic::Ordering::SeqCst);
            activity.store(true, atomic::Ordering::SeqCst);
            Self {
                counter: Arc::clone(counter),
                activity: Arc::clone(activity),
            }
        }
    }

    impl Drop for RunningJobGuard {
        fn drop(&mut self) {
            // Mark the interval as contaminated before making the live count zero,
            // so a racing heartbeat cannot mistake our own CPU time for host load.
            self.activity.store(true, atomic::Ordering::SeqCst);
            self.counter.fetch_sub(1, atomic::Ordering::SeqCst);
        }
    }

    pub fn bincode_req<T: serde::de::DeserializeOwned + 'static>(
        req: reqwest::blocking::RequestBuilder,
    ) -> Result<T> {
        // Work around tiny_http issue #151 by disabling HTTP pipeline with
        // `Connection: close`.
        let mut res = req.header(reqwest::header::CONNECTION, "close").send()?;
        let status = res.status();
        let mut body = vec![];
        res.copy_to(&mut body)
            .context("error reading response body")?;
        if !status.is_success() {
            Err(anyhow!(
                "Error {} (Headers={:?}): {}",
                status.as_u16(),
                res.headers(),
                String::from_utf8_lossy(&body)
            ))
        } else {
            bincode::deserialize(&body).map_err(Into::into)
        }
    }

    fn create_https_cert_and_privkey(addr: SocketAddr) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        let rsa_key = openssl::rsa::Rsa::<openssl::pkey::Private>::generate(2048)
            .context("failed to generate rsa privkey")?;
        let privkey_pem = rsa_key
            .private_key_to_pem()
            .context("failed to create pem from rsa privkey")?;
        let privkey: openssl::pkey::PKey<openssl::pkey::Private> =
            openssl::pkey::PKey::from_rsa(rsa_key)
                .context("failed to create openssl pkey from rsa privkey")?;
        let mut builder =
            openssl::x509::X509::builder().context("failed to create x509 builder")?;

        // Populate the certificate with the necessary parts, mostly from mkcert in openssl
        builder
            .set_version(2)
            .context("failed to set x509 version")?;
        let serial_number = openssl::bn::BigNum::from_u32(0)
            .and_then(|bn| bn.to_asn1_integer())
            .context("failed to create openssl asn1 0")?;
        builder
            .set_serial_number(serial_number.as_ref())
            .context("failed to set x509 serial number")?;
        let not_before = openssl::asn1::Asn1Time::days_from_now(0)
            .context("failed to create openssl not before asn1")?;
        builder
            .set_not_before(not_before.as_ref())
            .context("failed to set not before on x509")?;
        let not_after = openssl::asn1::Asn1Time::days_from_now(365)
            .context("failed to create openssl not after asn1")?;
        builder
            .set_not_after(not_after.as_ref())
            .context("failed to set not after on x509")?;
        builder
            .set_pubkey(privkey.as_ref())
            .context("failed to set pubkey for x509")?;

        let mut name = openssl::x509::X509Name::builder()?;
        name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, &addr.to_string())?;
        let name = name.build();

        builder
            .set_subject_name(&name)
            .context("failed to set subject name")?;
        builder
            .set_issuer_name(&name)
            .context("failed to set issuer name")?;

        // Add the SubjectAlternativeName
        let extension = openssl::x509::extension::SubjectAlternativeName::new()
            .ip(&addr.ip().to_string())
            .build(&builder.x509v3_context(None, None))
            .context("failed to build SAN extension for x509")?;
        builder
            .append_extension(extension)
            .context("failed to append SAN extension for x509")?;

        // Add ExtendedKeyUsage
        let ext_key_usage = openssl::x509::extension::ExtendedKeyUsage::new()
            .server_auth()
            .build()
            .context("failed to build EKU extension for x509")?;
        builder
            .append_extension(ext_key_usage)
            .context("fails to append EKU extension for x509")?;

        // Finish the certificate
        builder
            .sign(&privkey, openssl::hash::MessageDigest::sha256())
            .context("failed to sign x509 with sha256")?;
        let cert: openssl::x509::X509 = builder.build();
        let cert_pem = cert.to_pem().context("failed to create pem from x509")?;
        let cert_digest = cert
            .digest(openssl::hash::MessageDigest::sha256())
            .context("failed to create digest of x509 certificate")?
            .as_ref()
            .to_owned();

        Ok((cert_digest, cert_pem, privkey_pem))
    }

    // Messages that are non-sensitive and can be sent to the client
    #[derive(Debug)]
    pub struct ClientVisibleMsg(String);
    impl ClientVisibleMsg {
        pub fn from_nonsensitive(s: String) -> Self {
            ClientVisibleMsg(s)
        }
    }

    pub trait ClientAuthCheck: Send + Sync {
        fn check(&self, token: &str) -> StdResult<(), ClientVisibleMsg>;
    }
    pub type ServerAuthCheck = Box<dyn Fn(&str) -> Option<ServerId> + Send + Sync>;

    const JWT_KEY_LENGTH: usize = 256 / 8;
    static JWT_HEADER: LazyLock<jwt::Header> =
        LazyLock::new(|| jwt::Header::new(jwt::Algorithm::HS256));
    static JWT_VALIDATION: LazyLock<jwt::Validation> = LazyLock::new(|| {
        let mut validation = jwt::Validation::new(jwt::Algorithm::HS256);
        validation.leeway = 0;
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation
    });

    // Based on rouille::input::json::json_input
    #[derive(Debug)]
    pub enum RouilleBincodeError {
        BodyAlreadyExtracted,
        WrongContentType,
        ParseError(bincode::Error),
    }
    impl From<bincode::Error> for RouilleBincodeError {
        fn from(err: bincode::Error) -> RouilleBincodeError {
            RouilleBincodeError::ParseError(err)
        }
    }
    impl std::error::Error for RouilleBincodeError {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            match *self {
                RouilleBincodeError::ParseError(ref e) => Some(e),
                _ => None,
            }
        }
    }
    impl std::fmt::Display for RouilleBincodeError {
        fn fmt(
            &self,
            fmt: &mut std::fmt::Formatter<'_>,
        ) -> std::result::Result<(), std::fmt::Error> {
            write!(
                fmt,
                "{}",
                match *self {
                    RouilleBincodeError::BodyAlreadyExtracted => {
                        "the body of the request was already extracted"
                    }
                    RouilleBincodeError::WrongContentType => {
                        "the request didn't have a binary content type"
                    }
                    RouilleBincodeError::ParseError(_) => "error while parsing the bincode body",
                }
            )
        }
    }
    fn bincode_input<O>(request: &rouille::Request) -> std::result::Result<O, RouilleBincodeError>
    where
        O: serde::de::DeserializeOwned,
    {
        if let Some(header) = request.header("Content-Type") {
            if !header.starts_with("application/octet-stream") {
                return Err(RouilleBincodeError::WrongContentType);
            }
        } else {
            return Err(RouilleBincodeError::WrongContentType);
        }

        if let Some(mut b) = request.data() {
            bincode_deserialize_from(&mut b).map_err(From::from)
        } else {
            Err(RouilleBincodeError::BodyAlreadyExtracted)
        }
    }

    // Based on try_or_400 in rouille, but with logging
    #[derive(Serialize)]
    pub struct ErrJson {
        description: String,
        cause: Option<Box<ErrJson>>,
    }

    impl ErrJson {
        fn from_err<E: ?Sized + std::error::Error>(err: &E) -> ErrJson {
            let cause = err.source().map(ErrJson::from_err).map(Box::new);
            ErrJson {
                description: err.to_string(),
                cause,
            }
        }

        fn into_data(self) -> String {
            serde_json::to_string(&self).expect("infallible serialization for ErrJson failed")
        }
    }
    macro_rules! try_or_err_and_log {
        ($reqid:expr, $code:expr, $result:expr) => {
            match $result {
                Ok(r) => r,
                Err(err) => {
                    // TODO: would ideally just use error_chain
                    #[allow(unused_imports)]
                    use std::error::Error;
                    let mut err_msg = err.to_string();
                    let mut maybe_cause = err.source();
                    while let Some(cause) = maybe_cause {
                        err_msg.push_str(", caused by: ");
                        err_msg.push_str(&cause.to_string());
                        maybe_cause = cause.source();
                    }

                    warn!("Res {} error: {}", $reqid, err_msg);
                    let err: Box<dyn std::error::Error + 'static> = err.into();
                    let json = ErrJson::from_err(&*err);
                    return rouille::Response::json(&json).with_status_code($code);
                }
            }
        };
    }
    macro_rules! try_or_400_log {
        ($reqid:expr, $result:expr) => {
            try_or_err_and_log!($reqid, 400, $result)
        };
    }
    macro_rules! try_or_500_log {
        ($reqid:expr, $result:expr) => {
            try_or_err_and_log!($reqid, 500, $result)
        };
    }
    fn make_401_with_body(short_err: &str, body: ClientVisibleMsg) -> rouille::Response {
        rouille::Response {
            status_code: 401,
            headers: vec![(
                "WWW-Authenticate".into(),
                format!("Bearer error=\"{}\"", short_err).into(),
            )],
            data: rouille::ResponseBody::from_data(body.0),
            upgrade: None,
        }
    }
    fn make_401(short_err: &str) -> rouille::Response {
        make_401_with_body(short_err, ClientVisibleMsg(String::new()))
    }
    fn bearer_http_auth(request: &rouille::Request) -> Option<&str> {
        let header = request.header("Authorization")?;

        let mut split = header.splitn(2, ' ');

        let authtype = split.next()?;
        if authtype != "Bearer" {
            return None;
        }

        split.next()
    }

    /// Return `content` as a bincode-encoded `Response`.
    pub fn bincode_response<T>(content: &T) -> rouille::Response
    where
        T: serde::Serialize,
    {
        let data = bincode::serialize(content).context("Failed to serialize response body");
        let data = try_or_500_log!("bincode body serialization", data);

        rouille::Response {
            status_code: 200,
            headers: vec![
                ("Content-Type".into(), "application/octet-stream".into()),
                ("Content-Length".into(), data.len().to_string().into()),
            ],
            data: rouille::ResponseBody::from_data(data),
            upgrade: None,
        }
    }

    /// Return `content` as either a bincode or json encoded `Response`
    /// depending on the Accept header in `request`.
    pub fn prepare_response<T>(request: &rouille::Request, content: &T) -> rouille::Response
    where
        T: serde::Serialize,
    {
        accept!(request,
        "application/octet-stream" => bincode_response(content),
        "application/json" => rouille::Response::json(content),
        )
    }

    // Verification of job auth in a request
    macro_rules! job_auth_or_401 {
        ($request:ident, $job_authorizer:expr, $job_id:expr) => {{
            let verify_result = match bearer_http_auth($request) {
                Some(token) => $job_authorizer.verify_token($job_id, token),
                None => Err(anyhow!("no Authorization header")),
            };
            match verify_result {
                Ok(()) => (),
                Err(err) => {
                    let err: Box<dyn std::error::Error> = err.into();
                    let json = ErrJson::from_err(&*err);
                    return make_401_with_body("invalid_jwt", ClientVisibleMsg(json.into_data()));
                }
            }
        }};
    }

    #[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
    #[serde(deny_unknown_fields)]
    struct JobJwt {
        pub exp: u64,
        pub job_id: dist::JobId,
    }

    // Generation and verification of job auth
    struct JWTJobAuthorizer {
        server_key: Vec<u8>,
    }
    impl JWTJobAuthorizer {
        fn new(server_key: Vec<u8>) -> Box<Self> {
            Box::new(Self { server_key })
        }
    }
    impl dist::JobAuthorizer for JWTJobAuthorizer {
        fn generate_token(&self, job_id: JobId) -> Result<String> {
            let claims = JobJwt { exp: 0, job_id };
            let key = jwt::EncodingKey::from_secret(&self.server_key);
            jwt::encode(&JWT_HEADER, &claims, &key)
                .map_err(|e| anyhow!("Failed to create JWT for job: {}", e))
        }
        fn verify_token(&self, job_id: JobId, token: &str) -> Result<()> {
            let valid_claims = JobJwt { exp: 0, job_id };
            let key = jwt::DecodingKey::from_secret(&self.server_key);
            jwt::decode(token, &key, &JWT_VALIDATION)
                .map_err(|e| anyhow!("JWT decode failed: {}", e))
                .and_then(|res| {
                    fn identical_t<T>(_: &T, _: &T) {}
                    identical_t(&res.claims, &valid_claims);
                    if res.claims == valid_claims {
                        Ok(())
                    } else {
                        Err(anyhow!("mismatched claims"))
                    }
                })
        }
    }

    #[test]
    fn test_job_token_verification() {
        let ja = JWTJobAuthorizer::new(vec![1, 2, 2]);

        let job_id = JobId(55);
        let token = ja.generate_token(job_id).unwrap();

        let job_id2 = JobId(56);
        let token2 = ja.generate_token(job_id2).unwrap();

        let ja2 = JWTJobAuthorizer::new(vec![1, 2, 3]);

        // Check tokens are deterministic
        assert_eq!(token, ja.generate_token(job_id).unwrap());
        // Check token verification works
        assert!(ja.verify_token(job_id, &token).is_ok());
        assert!(ja.verify_token(job_id, &token2).is_err());
        assert!(ja.verify_token(job_id2, &token).is_err());
        assert!(ja.verify_token(job_id2, &token2).is_ok());
        // Check token verification with a different key fails
        assert!(ja2.verify_token(job_id, &token).is_err());
        assert!(ja2.verify_token(job_id2, &token2).is_err());
    }

    pub struct Scheduler<S> {
        public_addr: SocketAddr,
        handler: S,
        // Is this client permitted to use the scheduler?
        check_client_auth: Box<dyn ClientAuthCheck>,
        // Do we believe the server is who they appear to be?
        check_server_auth: ServerAuthCheck,
    }

    impl<S: dist::SchedulerIncoming + 'static> Scheduler<S> {
        pub fn new(
            public_addr: SocketAddr,
            handler: S,
            check_client_auth: Box<dyn ClientAuthCheck>,
            check_server_auth: ServerAuthCheck,
        ) -> Self {
            Self {
                public_addr,
                handler,
                check_client_auth,
                check_server_auth,
            }
        }

        pub fn start(self) -> Result<Infallible> {
            self.start_with_ready(|| Ok(()))
        }

        pub fn start_with_ready(self, on_ready: impl FnOnce() -> Result<()>) -> Result<Infallible> {
            let Self {
                public_addr,
                handler,
                check_client_auth,
                check_server_auth,
            } = self;
            let requester = SchedulerRequester {
                client: Mutex::new(
                    new_reqwest_blocking_client()
                        .context("failed to build scheduler HTTP client")?,
                ),
            };

            macro_rules! check_server_auth_or_err {
                ($request:ident) => {{
                    match bearer_http_auth($request).and_then(&*check_server_auth) {
                        Some(server_id) => {
                            let origin_ip = if let Some(header_val) = $request.header("X-Real-IP") {
                                trace!("X-Real-IP: {:?}", header_val);
                                match header_val.parse() {
                                    Ok(ip) => ip,
                                    Err(err) => {
                                        warn!(
                                            "X-Real-IP value {:?} could not be parsed: {:?}",
                                            header_val, err
                                        );
                                        return rouille::Response::empty_400();
                                    }
                                }
                            } else {
                                $request.remote_addr().ip()
                            };
                            if server_id.addr().ip() != origin_ip {
                                trace!("server ip: {:?}", server_id.addr().ip());
                                trace!("request ip: {:?}", $request.remote_addr().ip());
                                return make_401("invalid_bearer_token_mismatched_address");
                            } else {
                                server_id
                            }
                        }
                        None => return make_401("invalid_bearer_token"),
                    }
                }};
            }

            fn maybe_update_certs(
                client: &mut reqwest::blocking::Client,
                certs: &mut HashMap<ServerId, (Vec<u8>, Vec<u8>)>,
                server_id: ServerId,
                cert_digest: Vec<u8>,
                cert_pem: Vec<u8>,
            ) -> Result<()> {
                if let Some((saved_cert_digest, _)) = certs.get(&server_id)
                    && saved_cert_digest == &cert_digest
                {
                    return Ok(());
                }
                info!(
                    "Adding new certificate for {} to scheduler",
                    server_id.addr()
                );
                let mut client_builder = new_reqwest_blocking_builder()?;
                // Add all the certificates we know about
                client_builder = client_builder.add_root_certificate(
                    reqwest::Certificate::from_pem(&cert_pem)
                        .context("failed to interpret pem as certificate")?,
                );
                for (_, cert_pem) in certs.values() {
                    client_builder = client_builder.add_root_certificate(
                        reqwest::Certificate::from_pem(cert_pem).expect("previously valid cert"),
                    );
                }
                // Finish the client
                let new_client = client_builder
                    // Disable connection pool to avoid broken connection
                    // between runtime
                    .pool_max_idle_per_host(0)
                    .build()
                    .context("failed to create a HTTP client")?;
                // Use the updated certificates
                *client = new_client;
                certs.insert(server_id, (cert_digest, cert_pem));
                Ok(())
            }

            info!("Scheduler listening for clients on {}", public_addr);
            let request_count = atomic::AtomicUsize::new(0);
            // From server_id -> cert_digest, cert_pem
            let server_certificates: Mutex<HashMap<ServerId, (Vec<u8>, Vec<u8>)>> =
                Default::default();

            let server = rouille::Server::new(public_addr, move |request| {
                let req_id = request_count.fetch_add(1, atomic::Ordering::SeqCst);
                trace!(target: "sccache_http", "Req {} ({}): {:?}", req_id, request.remote_addr(), request);
                let response = (|| router!(request,
                    (POST) (/api/v1/scheduler/alloc_job) => {
                        let bearer_auth = match bearer_http_auth(request) {
                            Some(s) => s,
                            None => return make_401("no_bearer_auth"),
                        };
                        match check_client_auth.check(bearer_auth) {
                            Ok(()) => (),
                            Err(client_msg) => {
                                warn!("Bearer auth failed: {:?}", client_msg);
                                return make_401_with_body("bearer_auth_failed", client_msg)
                            },
                        }
                        let toolchain = try_or_400_log!(req_id, bincode_input(request));
                        trace!("Req {}: alloc_job: {:?}", req_id, toolchain);

                        let alloc_job_res: AllocJobResult = try_or_500_log!(req_id, handler.handle_alloc_job(&requester, toolchain));
                        let certs = server_certificates.lock().expect("server certificates lock poisoned");
                        let res = AllocJobHttpResponse::from_alloc_job_result(alloc_job_res, &certs);
                        prepare_response(request, &res)
                    },
                    (GET) (/api/v1/scheduler/server_certificate/{server_id: ServerId}) => {
                        let certs = {
                            let guard = server_certificates.lock().expect("server certificates lock poisoned");
                            guard.get(&server_id).map(|v|v.to_owned())
                        };

                        let (cert_digest, cert_pem) = try_or_500_log!(req_id, certs
                            .context("server cert not available"));
                        let res = ServerCertificateHttpResponse {
                            cert_digest,
                            cert_pem,
                        };
                        prepare_response(request, &res)
                    },
                    (POST) (/api/v1/scheduler/heartbeat_server) => {
                        let server_id = check_server_auth_or_err!(request);
                        let heartbeat_server = try_or_400_log!(req_id, bincode_input(request));
                        trace!(target: "sccache_heartbeat", "Req {}: heartbeat_server: {:?}", req_id, heartbeat_server);

                        let HeartbeatServerHttpRequest { num_cpus, jwt_key, server_nonce, cert_digest, cert_pem } = heartbeat_server;
                        try_or_500_log!(req_id, maybe_update_certs(
                            &mut requester.client.lock().expect("client lock poisoned"),
                            &mut server_certificates.lock().expect("server certificates lock poisoned"),
                            server_id, cert_digest, cert_pem
                        ));
                        let job_authorizer = JWTJobAuthorizer::new(jwt_key);
                        let res: HeartbeatServerResult = try_or_500_log!(req_id, handler.handle_heartbeat_server(
                            server_id, server_nonce,
                            num_cpus,
                            job_authorizer
                        ));
                        prepare_response(request, &res)
                    },
                    (POST) (/api/v1/scheduler/job_state/{job_id: JobId}) => {
                        let server_id = check_server_auth_or_err!(request);
                        let job_state = try_or_400_log!(req_id, bincode_input(request));
                        trace!("Req {}: job state: {:?}", req_id, job_state);

                        let res: UpdateJobStateResult = try_or_500_log!(req_id, handler.handle_update_job_state(
                            job_id, server_id, job_state
                        ));
                        prepare_response(request, &res)
                    },
                    (GET) (/api/v1/scheduler/status) => {
                        let res: SchedulerStatusResult = try_or_500_log!(req_id, handler.handle_status());
                        prepare_response(request, &res)
                    },
                    _ => {
                        warn!("Unknown request {:?}", request);
                        rouille::Response::empty_404()
                    },
                ))();
                 trace!(target: "sccache_http", "Res {}: {:?}", req_id, response);
                response
            }).map_err(|e| anyhow!(format!("Failed to start http server for sccache scheduler: {}", e)))?;

            // This limit is rouille's default for `start_server_with_pool`, which
            // we would use, except that interface doesn't permit any sort of
            // error handling to be done.
            let server = server.pool_size(num_cpus() * 8);
            on_ready().context("failed to report scheduler readiness")?;
            server.run();

            panic!("Rouille server terminated")
        }
    }

    struct SchedulerRequester {
        client: Mutex<reqwest::blocking::Client>,
    }

    impl dist::SchedulerOutgoing for SchedulerRequester {
        fn do_assign_job(
            &self,
            server_id: ServerId,
            job_id: JobId,
            tc: Toolchain,
            auth: String,
        ) -> Result<AssignJobResult> {
            let url = urls::server_assign_job(server_id, job_id);
            let req = self.client.lock().expect("client lock poisoned").post(url);
            bincode_req(req.bearer_auth(auth).bincode(&tc)?)
                .context("POST to scheduler assign_job failed")
        }
    }

    pub struct Server<S> {
        bind_address: SocketAddr,
        scheduler_url: reqwest::Url,
        scheduler_auth: String,
        // HTTPS pieces all the builders will use for connection encryption
        cert_digest: Vec<u8>,
        cert_pem: Vec<u8>,
        privkey_pem: Vec<u8>,
        // Key used to sign any requests relating to jobs
        jwt_key: Vec<u8>,
        // Randomly generated nonce to allow the scheduler to detect server restarts
        server_nonce: ServerNonce,
        handler: S,
    }

    impl<S: dist::ServerIncoming + 'static> Server<S> {
        pub fn new(
            public_addr: SocketAddr,
            bind_address: Option<SocketAddr>,
            scheduler_url: reqwest::Url,
            scheduler_auth: String,
            handler: S,
        ) -> Result<Self> {
            let (cert_digest, cert_pem, privkey_pem) =
                create_https_cert_and_privkey(public_addr)
                    .context("failed to create HTTPS certificate for server")?;
            let mut jwt_key = vec![0; JWT_KEY_LENGTH];
            OsRng.fill_bytes(&mut jwt_key);
            let server_nonce = ServerNonce::new();

            Ok(Self {
                bind_address: bind_address.unwrap_or(public_addr),
                scheduler_url,
                scheduler_auth,
                cert_digest,
                cert_pem,
                privkey_pem,
                jwt_key,
                server_nonce,
                handler,
            })
        }

        pub fn start(self) -> Result<Infallible> {
            let Self {
                bind_address,
                scheduler_url,
                scheduler_auth,
                cert_digest,
                cert_pem,
                privkey_pem,
                jwt_key,
                server_nonce,
                handler,
            } = self;
            let mut load_aware_capacity = LoadAwareCapacity::from_env()?;
            if let Some(state) = load_aware_capacity.as_mut() {
                state.sample_initial_host_load();
            }
            let running_jobs = Arc::new(atomic::AtomicUsize::new(0));
            let job_activity = Arc::new(atomic::AtomicBool::new(false));
            let heartbeat_running_jobs = Arc::clone(&running_jobs);
            let heartbeat_job_activity = Arc::clone(&job_activity);
            let heartbeat_jwt_key = jwt_key.clone();
            let heartbeat_cert_pem = cert_pem.clone();
            let job_authorizer = JWTJobAuthorizer::new(jwt_key);
            let heartbeat_url = urls::scheduler_heartbeat_server(&scheduler_url);
            let requester = ServerRequester {
                client: new_reqwest_blocking_client()
                    .context("failed to build scheduler requester HTTP client")?,
                scheduler_url,
                scheduler_auth: scheduler_auth.clone(),
            };
            let heartbeat_client =
                new_reqwest_blocking_client().context("failed to build heartbeat HTTP client")?;

            // TODO: detect if this panics
            thread::spawn(move || {
                let mut use_initial_capacity = load_aware_capacity.is_some();
                loop {
                    trace!(target: "sccache_heartbeat", "Performing heartbeat");
                    let advertised_cpus =
                        load_aware_capacity.as_mut().map_or_else(num_cpus, |state| {
                            if use_initial_capacity {
                                use_initial_capacity = false;
                                state.current_capacity()
                            } else {
                                state.advertised_cpus(
                                    &heartbeat_running_jobs,
                                    &heartbeat_job_activity,
                                )
                            }
                        });
                    let heartbeat_req = HeartbeatServerHttpRequest {
                        num_cpus: advertised_cpus,
                        jwt_key: heartbeat_jwt_key.clone(),
                        server_nonce: server_nonce.clone(),
                        cert_digest: cert_digest.clone(),
                        cert_pem: heartbeat_cert_pem.clone(),
                    };
                    let heartbeat_result = bincode_req(
                        heartbeat_client
                            .post(heartbeat_url.clone())
                            .bearer_auth(scheduler_auth.clone())
                            .bincode(&heartbeat_req)
                            .expect("failed to serialize heartbeat"),
                    );
                    match heartbeat_result {
                        Ok(HeartbeatServerResult { is_new }) => {
                            trace!(target: "sccache_heartbeat", "Heartbeat success is_new={}", is_new);
                            // TODO: if is_new, terminate all running jobs
                            if is_new {
                                info!("Server connected to scheduler");
                            }
                            thread::sleep(HEARTBEAT_INTERVAL);
                        }
                        Err(e) => {
                            error!(target: "sccache_heartbeat", "Failed to send heartbeat to server: {}", e);
                            thread::sleep(HEARTBEAT_ERROR_INTERVAL);
                        }
                    }
                }
            });

            info!("Server listening for clients on {}", bind_address);
            let request_count = atomic::AtomicUsize::new(0);

            let server = rouille::Server::new_ssl(bind_address, move |request| {
                let req_id = request_count.fetch_add(1, atomic::Ordering::SeqCst);
                trace!("Req {} ({}): {:?}", req_id, request.remote_addr(), request);
                let response = (|| router!(request,
                    (POST) (/api/v1/distserver/assign_job/{job_id: JobId}) => {
                        job_auth_or_401!(request, &job_authorizer, job_id);
                        let toolchain = try_or_400_log!(req_id, bincode_input(request));
                        trace!("Req {}: assign_job({}): {:?}", req_id, job_id, toolchain);

                        let res: AssignJobResult = try_or_500_log!(req_id, handler.handle_assign_job(job_id, toolchain));
                        prepare_response(request, &res)
                    },
                    (POST) (/api/v1/distserver/submit_toolchain/{job_id: JobId}) => {
                        job_auth_or_401!(request, &job_authorizer, job_id);
                        trace!("Req {}: submit_toolchain({})", req_id, job_id);

                        let body = request.data().expect("body was already read in submit_toolchain");
                        let toolchain_rdr = ToolchainReader(Box::new(body));
                        let _running_job = RunningJobGuard::new(&running_jobs, &job_activity);
                        let res: SubmitToolchainResult = try_or_500_log!(req_id, handler.handle_submit_toolchain(&requester, job_id, toolchain_rdr));
                        prepare_response(request, &res)
                    },
                    (POST) (/api/v1/distserver/run_job/{job_id: JobId}) => {
                        job_auth_or_401!(request, &job_authorizer, job_id);

                        let mut body = request.data().expect("body was already read in run_job");
                        let bincode_length = try_or_500_log!(req_id, body.read_u32::<BigEndian>()
                            .context("failed to read run job input length")) as u64;

                        let mut bincode_reader = body.take(bincode_length);
                        let runjob = try_or_500_log!(req_id, bincode_deserialize_from(&mut bincode_reader)
                            .context("failed to deserialize run job request"));
                        trace!("Req {}: run_job({}): {:?}", req_id, job_id, runjob);
                        let RunJobHttpRequest { command, outputs } = runjob;
                        let body = bincode_reader.into_inner();
                        let inputs_rdr = InputsReader(Box::new(ZlibReadDecoder::new(body)));
                        let outputs = outputs.into_iter().collect();

                        let _running_job = RunningJobGuard::new(&running_jobs, &job_activity);
                        let res: RunJobResult = try_or_500_log!(req_id, handler.handle_run_job(&requester, job_id, command, outputs, inputs_rdr));
                        prepare_response(request, &res)
                    },
                    _ => {
                        warn!("Unknown request {:?}", request);
                        rouille::Response::empty_404()
                    },
                ))();
                trace!("Res {}: {:?}", req_id, response);
                response
            }, cert_pem, privkey_pem).map_err(|e| anyhow!(format!("Failed to start http server for sccache server: {}", e)))?;

            // This limit is rouille's default for `start_server_with_pool`, which
            // we would use, except that interface doesn't permit any sort of
            // error handling to be done.
            let server = server.pool_size(num_cpus() * 8);
            server.run();

            panic!("Rouille server terminated")
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[serial_test::serial]
    fn load_aware_server_heartbeat_and_run_job_path() {
        use byteorder::WriteBytesExt;
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::net::TcpListener;

        struct TestServer;
        impl dist::ServerIncoming for TestServer {
            fn handle_assign_job(&self, _job_id: JobId, _tc: Toolchain) -> Result<AssignJobResult> {
                Ok(AssignJobResult {
                    state: JobState::Ready,
                    need_toolchain: false,
                })
            }

            fn handle_submit_toolchain(
                &self,
                _requester: &dyn dist::ServerOutgoing,
                _job_id: JobId,
                _tc_rdr: ToolchainReader<'_>,
            ) -> Result<SubmitToolchainResult> {
                Ok(SubmitToolchainResult::Success)
            }

            fn handle_run_job(
                &self,
                _requester: &dyn dist::ServerOutgoing,
                _job_id: JobId,
                _command: dist::CompileCommand,
                _outputs: Vec<String>,
                _inputs_rdr: InputsReader<'_>,
            ) -> Result<RunJobResult> {
                Ok(RunJobResult::JobNotFound)
            }
        }

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = probe.local_addr().unwrap();
        drop(probe);
        let scheduler_url = reqwest::Url::parse("http://127.0.0.1:9").unwrap();

        unsafe {
            env::set_var(LOAD_AWARE_CPU_PERCENT_ENV, "100");
            env::set_var(LOAD_AWARE_REENABLE_SECONDS_ENV, "0");
        }
        let server = Server::new(
            server_addr,
            None,
            scheduler_url,
            "test-scheduler-auth".to_owned(),
            TestServer,
        )
        .unwrap();
        let cert = reqwest::Certificate::from_pem(&server.cert_pem).unwrap();
        let job_authorizer = JWTJobAuthorizer::new(server.jwt_key.clone());
        let job_id = JobId(42);
        let auth = job_authorizer.generate_token(job_id).unwrap();

        thread::spawn(move || {
            let _ = server.start();
        });

        let client = reqwest::blocking::ClientBuilder::new()
            .add_root_certificate(cert)
            .build()
            .unwrap();
        let base = format!("https://{server_addr}");
        let mut ready = false;
        for _ in 0..100 {
            if client.get(&base).send().is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(ready);

        let assign = client
            .post(format!("{base}/api/v1/distserver/assign_job/{job_id}"))
            .bearer_auth(&auth)
            .bincode(&Toolchain {
                archive_id: crate::util::Digest::reader_sync(&b"test-toolchain"[..]).unwrap(),
            })
            .unwrap()
            .send()
            .unwrap();
        assert!(assign.status().is_success());

        let submit = client
            .post(format!(
                "{base}/api/v1/distserver/submit_toolchain/{job_id}"
            ))
            .bearer_auth(&auth)
            .body(Vec::new())
            .send()
            .unwrap();
        assert!(submit.status().is_success());

        let run = RunJobHttpRequest {
            command: dist::CompileCommand {
                executable: "true".to_owned(),
                arguments: Vec::new(),
                env_vars: Vec::new(),
                cwd: "/".to_owned(),
            },
            outputs: Vec::new(),
        };
        let encoded = bincode::serialize(&run).unwrap();
        let mut body = Vec::new();
        body.write_u32::<BigEndian>(encoded.len() as u32).unwrap();
        body.extend_from_slice(&encoded);
        let encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        body.extend_from_slice(&encoder.finish().unwrap());

        let run = client
            .post(format!("{base}/api/v1/distserver/run_job/{job_id}"))
            .bearer_auth(&auth)
            .body(body)
            .send()
            .unwrap();
        assert!(run.status().is_success());

        unsafe {
            env::remove_var(LOAD_AWARE_CPU_PERCENT_ENV);
            env::remove_var(LOAD_AWARE_REENABLE_SECONDS_ENV);
        }
        // Let the heartbeat thread execute at least one request construction.
        thread::sleep(Duration::from_millis(50));
    }

    struct ServerRequester {
        client: reqwest::blocking::Client,
        scheduler_url: reqwest::Url,
        scheduler_auth: String,
    }

    impl dist::ServerOutgoing for ServerRequester {
        fn do_update_job_state(
            &self,
            job_id: JobId,
            state: JobState,
        ) -> Result<UpdateJobStateResult> {
            let url = urls::scheduler_job_state(&self.scheduler_url, job_id);
            bincode_req(
                self.client
                    .post(url)
                    .bearer_auth(self.scheduler_auth.clone())
                    .bincode(&state)?,
            )
            .context("POST to scheduler job_state failed")
        }
    }
}

#[cfg(feature = "dist-client")]
mod client {
    use super::super::cache;
    use crate::config;
    use crate::dist::pkg::{InputsPackager, ToolchainPackager};
    use crate::dist::{
        self, AllocJobResult, CompileCommand, JobAlloc, PathTransformer, RunJobResult,
        SchedulerStatusResult, SubmitToolchainResult, Toolchain,
    };

    use async_trait::async_trait;
    use byteorder::{BigEndian, WriteBytesExt};
    use flate2::Compression;
    use flate2::write::ZlibEncoder as ZlibWriteEncoder;
    use futures::TryFutureExt;
    use reqwest::Body;
    use std::collections::HashMap;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use super::common::{
        AllocJobHttpResponse, ReqwestRequestBuilderExt, RunJobHttpRequest,
        ServerCertificateHttpResponse, bincode_req_fut,
    };
    use super::urls;
    use crate::errors::*;
    use crate::util::new_reqwest_client_builder;

    const REQUEST_TIMEOUT_SECS: u64 = 1200;
    const CONNECT_TIMEOUT_SECS: u64 = 5;

    pub struct Client {
        auth_token: String,
        scheduler_url: reqwest::Url,
        // cert_digest -> cert_pem
        server_certs: Arc<Mutex<HashMap<Vec<u8>, Vec<u8>>>>,
        client: Arc<Mutex<reqwest::Client>>,
        pool: tokio::runtime::Handle,
        tc_cache: Arc<cache::ClientToolchains>,
        rewrite_includes_only: bool,
    }

    impl Client {
        pub fn new(
            pool: &tokio::runtime::Handle,
            scheduler_url: reqwest::Url,
            cache_dir: &Path,
            cache_size: u64,
            toolchain_configs: &[config::DistToolchainConfig],
            auth_token: String,
            rewrite_includes_only: bool,
        ) -> Result<Self> {
            let timeout = Duration::new(REQUEST_TIMEOUT_SECS, 0);
            let connect_timeout = Duration::new(CONNECT_TIMEOUT_SECS, 0);
            let client = new_reqwest_client_builder()?
                .timeout(timeout)
                .connect_timeout(connect_timeout)
                // Disable connection pool to avoid broken connection
                // between runtime
                .pool_max_idle_per_host(0)
                .build()
                .context("failed to create an async HTTP client")?;
            let client_toolchains =
                cache::ClientToolchains::new(cache_dir, cache_size, toolchain_configs)
                    .context("failed to initialise client toolchains")?;
            Ok(Self {
                auth_token,
                scheduler_url,
                server_certs: Default::default(),
                client: Arc::new(Mutex::new(client)),
                pool: pool.clone(),
                tc_cache: Arc::new(client_toolchains),
                rewrite_includes_only,
            })
        }

        fn update_certs(
            client: &mut reqwest::Client,
            certs: &mut HashMap<Vec<u8>, Vec<u8>>,
            cert_digest: Vec<u8>,
            cert_pem: Vec<u8>,
        ) -> Result<()> {
            let mut client_async_builder = new_reqwest_client_builder()?;
            // Add all the certificates we know about
            client_async_builder = client_async_builder.add_root_certificate(
                reqwest::Certificate::from_pem(&cert_pem)
                    .context("failed to interpret pem as certificate")?,
            );
            for cert_pem in certs.values() {
                client_async_builder = client_async_builder.add_root_certificate(
                    reqwest::Certificate::from_pem(cert_pem).expect("previously valid cert"),
                );
            }
            // Finish the client
            let timeout = Duration::new(REQUEST_TIMEOUT_SECS, 0);
            let new_client_async = client_async_builder
                .timeout(timeout)
                // Disable keep-alive
                .pool_max_idle_per_host(0)
                .build()
                .context("failed to create an async HTTP client")?;
            // Use the updated certificates
            *client = new_client_async;
            certs.insert(cert_digest, cert_pem);
            Ok(())
        }
    }

    #[async_trait]
    impl dist::Client for Client {
        async fn do_alloc_job(&self, tc: Toolchain) -> Result<AllocJobResult> {
            let scheduler_url = self.scheduler_url.clone();
            let url = urls::scheduler_alloc_job(&scheduler_url);
            let mut req = self.client.lock().expect("client lock poisoned").post(url);
            req = req.bearer_auth(self.auth_token.clone()).bincode(&tc)?;

            let client = self.client.clone();
            let server_certs = self.server_certs.clone();

            match bincode_req_fut(req).await? {
                AllocJobHttpResponse::Success {
                    job_alloc,
                    need_toolchain,
                    cert_digest,
                } => {
                    let server_id = job_alloc.server_id;
                    let alloc_job_res = Ok(AllocJobResult::Success {
                        job_alloc,
                        need_toolchain,
                    });
                    if server_certs
                        .lock()
                        .expect("server certs lock poisoned")
                        .contains_key(&cert_digest)
                    {
                        return alloc_job_res;
                    }
                    info!(
                        "Need to request new certificate for server {}",
                        server_id.addr()
                    );
                    let url = urls::scheduler_server_certificate(&scheduler_url, server_id);
                    let req = client.lock().expect("client lock poisoned").get(url);
                    let res: ServerCertificateHttpResponse = bincode_req_fut(req)
                        .await
                        .context("GET to scheduler server_certificate failed")?;

                    // TODO: Move to asynchronous reqwest client only.
                    // This function internally builds a blocking reqwest client;
                    // However, it does so by utilizing a runtime which it drops,
                    // triggering (rightfully) a sanity check that prevents from
                    // dropping a runtime in asynchronous context.
                    // For the time being, we work around this by off-loading it
                    // to a dedicated blocking-friendly thread pool.
                    let _ = self
                        .pool
                        .spawn_blocking(move || {
                            Self::update_certs(
                                &mut client.lock().expect("client lock poisoned"),
                                &mut server_certs.lock().expect("server certs lock poisoned"),
                                res.cert_digest,
                                res.cert_pem,
                            )
                            .context("Failed to update certificate")
                            .unwrap_or_else(|e| warn!("Failed to update certificate: {:?}", e));
                        })
                        .await;

                    alloc_job_res
                }
                AllocJobHttpResponse::Fail { msg } => Ok(AllocJobResult::Fail { msg }),
            }
        }

        async fn do_get_status(&self) -> Result<SchedulerStatusResult> {
            let scheduler_url = self.scheduler_url.clone();
            let url = urls::scheduler_status(&scheduler_url);
            let req = self.client.lock().expect("client lock poisoned").get(url);
            bincode_req_fut(req).await
        }

        async fn do_submit_toolchain(
            &self,
            job_alloc: JobAlloc,
            tc: Toolchain,
        ) -> Result<SubmitToolchainResult> {
            match self.tc_cache.get_toolchain(&tc) {
                Ok(Some(toolchain_file)) => {
                    let url = urls::server_submit_toolchain(job_alloc.server_id, job_alloc.job_id);
                    let req = self.client.lock().expect("client lock poisoned").post(url);
                    let toolchain_file = tokio::fs::File::from_std(toolchain_file.into());
                    let toolchain_file_stream = tokio_util::io::ReaderStream::new(toolchain_file);
                    let body = Body::wrap_stream(toolchain_file_stream);
                    let req = req.bearer_auth(job_alloc.auth).body(body);
                    bincode_req_fut(req).await
                }
                Ok(None) => Err(anyhow!("couldn't find toolchain locally")),
                Err(e) => Err(e),
            }
        }

        async fn do_run_job(
            &self,
            job_alloc: JobAlloc,
            command: CompileCommand,
            outputs: Vec<String>,
            inputs_packager: Box<dyn InputsPackager>,
        ) -> Result<(RunJobResult, PathTransformer)> {
            let url = urls::server_run_job(job_alloc.server_id, job_alloc.job_id);

            let (body, path_transformer) = self
                .pool
                .spawn_blocking(move || -> Result<_> {
                    let bincode = bincode::serialize(&RunJobHttpRequest { command, outputs })
                        .context("failed to serialize run job request")?;
                    let bincode_length = bincode.len();

                    let mut body = vec![];
                    body.write_u32::<BigEndian>(bincode_length as u32)
                        .expect("Infallible write of bincode length to vec failed");
                    body.write_all(&bincode)
                        .expect("Infallible write of bincode body to vec failed");
                    let path_transformer;
                    {
                        let mut compressor = ZlibWriteEncoder::new(&mut body, Compression::fast());
                        path_transformer = inputs_packager
                            .write_inputs(&mut compressor)
                            .context("Could not write inputs for compilation")?;
                        compressor.flush().context("failed to flush compressor")?;
                        trace!(
                            "Compressed inputs from {} -> {}",
                            compressor.total_in(),
                            compressor.total_out()
                        );
                        compressor.finish().context("failed to finish compressor")?;
                    }

                    Ok((body, path_transformer))
                })
                .await??;
            let mut req = self.client.lock().expect("client lock poisoned").post(url);
            req = req.bearer_auth(job_alloc.auth.clone()).bytes(body);
            bincode_req_fut(req)
                .map_ok(|res| (res, path_transformer))
                .await
        }

        async fn put_toolchain(
            &self,
            compiler_path: PathBuf,
            weak_key: String,
            toolchain_packager: Box<dyn ToolchainPackager>,
        ) -> Result<(Toolchain, Option<(String, PathBuf)>)> {
            let compiler_path = compiler_path.clone();
            let weak_key = weak_key.clone();
            let tc_cache = self.tc_cache.clone();

            self.pool
                .spawn_blocking(move || {
                    tc_cache.put_toolchain(&compiler_path, &weak_key, toolchain_packager)
                })
                .await?
        }

        fn rewrite_includes_only(&self) -> bool {
            self.rewrite_includes_only
        }
        fn get_custom_toolchain(&self, exe: &Path) -> Option<PathBuf> {
            match self.tc_cache.get_custom_toolchain(exe) {
                Some(Ok((_, _, path))) => Some(path),
                _ => None,
            }
        }
    }
}
