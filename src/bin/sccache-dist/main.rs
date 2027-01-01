#[macro_use]
extern crate log;

use anyhow::{Context, Result, bail};
use base64::Engine;
use rand::{RngCore, rngs::OsRng};
use sccache::config::{
    INSECURE_DIST_CLIENT_TOKEN, scheduler as scheduler_config, server as server_config,
};
use sccache::dist::{
    self, AllocJobResult, AssignJobResult, BuilderIncoming, CompileCommand, HeartbeatServerResult,
    InputsReader, JobAlloc, JobAuthorizer, JobComplete, JobId, JobState, RunJobResult,
    SchedulerIncoming, SchedulerOutgoing, SchedulerStatusResult, ServerId, ServerIncoming,
    ServerNonce, ServerOutgoing, SubmitToolchainResult, TcCache, Toolchain, ToolchainReader,
    UpdateJobStateResult,
};
use sccache::util::BASE64_URL_SAFE_ENGINE;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet, btree_map};
use std::env;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

#[cfg_attr(target_os = "freebsd", path = "build_freebsd.rs")]
mod build;

mod cmdline;
mod startup;
mod token_check;

use cmdline::{AuthSubcommand, Command};

pub const INSECURE_DIST_SERVER_TOKEN: &str = "dangerously_insecure_server";

#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    target_os = "freebsd"
)))]
fn main() {
    compile_error!("Distributed compilation is only supported on Linux/x86_64 and FreeBSD!");
}

// Only supported on x86_64 Linux machines and on FreeBSD
#[cfg(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64"),
    target_os = "freebsd"
))]
fn main() {
    init_logging();

    let incr_env_strs = ["CARGO_BUILD_INCREMENTAL", "CARGO_INCREMENTAL"];
    incr_env_strs
        .iter()
        .for_each(|incr_str| match env::var(incr_str) {
            Ok(incr_val) if incr_val == "1" => {
                println!(
                    "sccache: incremental compilation is prohibited: Unset {} to continue.",
                    incr_str
                );
                std::process::exit(1);
            }
            _ => (),
        });

    let command = match cmdline::try_parse_from(env::args()) {
        Ok(cmd) => cmd,
        Err(e) => match e.downcast::<clap::error::Error>() {
            Ok(clap_err) => clap_err.exit(),
            Err(some_other_err) => {
                println!("sccache-dist: {some_other_err}");
                for source_err in some_other_err.chain().skip(1) {
                    println!("sccache-dist: caused by: {source_err}");
                }
                std::process::exit(1);
            }
        },
    };

    std::process::exit(match run(command) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sccache-dist: error: {}", e);

            for e in e.chain().skip(1) {
                eprintln!("sccache-dist: caused by: {}", e);
            }
            2
        }
    });
}

fn create_server_token(server_id: ServerId, auth_token: &str) -> String {
    format!("{} {}", server_id.addr(), auth_token)
}
fn check_server_token(server_token: &str, auth_token: &str) -> Option<ServerId> {
    let mut split = server_token.splitn(2, ' ');
    let server_addr = split.next().and_then(|addr| addr.parse().ok())?;
    match split.next() {
        Some(t) if t == auth_token => Some(ServerId::new(server_addr)),
        Some(_) | None => None,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerJwt {
    exp: u64,
    server_id: ServerId,
}
fn create_jwt_server_token(
    server_id: ServerId,
    header: &jwt::Header,
    key: &[u8],
) -> Result<String> {
    let key = jwt::EncodingKey::from_secret(key);
    jwt::encode(header, &ServerJwt { exp: 0, server_id }, &key).map_err(Into::into)
}
fn dangerous_insecure_extract_jwt_server_token(server_token: &str) -> Result<ServerId> {
    jwt::dangerous::insecure_decode::<ServerJwt>(server_token)
        .map(|res| res.claims.server_id)
        .map_err(Into::into)
}
fn jwt_server_token_validation() -> jwt::Validation {
    let mut validation = jwt::Validation::new(jwt::Algorithm::HS256);
    validation.leeway = 0;
    validation.validate_exp = false;
    validation.validate_nbf = false;
    validation
}
fn check_jwt_server_token(
    server_token: &str,
    key: &[u8],
    validation: &jwt::Validation,
) -> Option<ServerId> {
    let key = jwt::DecodingKey::from_secret(key);
    jwt::decode::<ServerJwt>(server_token, &key, validation)
        .map(|res| res.claims.server_id)
        .ok()
}

fn run(command: Command) -> Result<i32> {
    match command {
        Command::Auth(AuthSubcommand::Base64 { num_bytes }) => {
            let mut bytes = vec![0; num_bytes];
            OsRng.fill_bytes(&mut bytes);
            // As long as it can be copied, it doesn't matter if this is base64 or hex etc
            println!("{}", BASE64_URL_SAFE_ENGINE.encode(bytes));
            Ok(0)
        }
        Command::Auth(AuthSubcommand::JwtHS256ServerToken {
            secret_key,
            server_id,
        }) => {
            let header = jwt::Header::new(jwt::Algorithm::HS256);
            let secret_key = BASE64_URL_SAFE_ENGINE.decode(secret_key)?;
            let token = create_jwt_server_token(server_id, &header, &secret_key)
                .context("Failed to create server token")?;
            println!("{}", token);
            Ok(0)
        }

        Command::Scheduler(scheduler_config::Config {
            public_addr,
            client_auth,
            server_auth,
        }) => {
            if matches!(&server_auth, scheduler_config::ServerAuth::Insecure) {
                warn!("Scheduler starting with DANGEROUSLY_INSECURE server authentication");
            }
            startup::run(|notifier| {
                let check_server_auth: dist::http::ServerAuthCheck = match server_auth {
                    scheduler_config::ServerAuth::Insecure => {
                        let token = INSECURE_DIST_SERVER_TOKEN;
                        Box::new(move |server_token| check_server_token(server_token, token))
                    }
                    scheduler_config::ServerAuth::Token { token } => {
                        Box::new(move |server_token| check_server_token(server_token, &token))
                    }
                    scheduler_config::ServerAuth::JwtHS256 { secret_key } => {
                        let secret_key = BASE64_URL_SAFE_ENGINE
                            .decode(secret_key)
                            .context("Secret key base64 invalid")?;
                        if secret_key.len() != 256 / 8 {
                            bail!("Size of secret key incorrect")
                        }
                        let validation = jwt_server_token_validation();
                        Box::new(move |server_token| {
                            check_jwt_server_token(server_token, &secret_key, &validation)
                        })
                    }
                };

                let check_client_auth: Box<dyn dist::http::ClientAuthCheck> = match client_auth {
                    scheduler_config::ClientAuth::Insecure => Box::new(token_check::EqCheck::new(
                        INSECURE_DIST_CLIENT_TOKEN.to_owned(),
                    )),
                    scheduler_config::ClientAuth::Token { token } => {
                        Box::new(token_check::EqCheck::new(token))
                    }
                    scheduler_config::ClientAuth::JwtValidate {
                        audience,
                        issuer,
                        jwks_url,
                    } => Box::new(
                        token_check::ValidJWTCheck::new(audience, issuer, &jwks_url)
                            .context("Failed to create a checker for valid JWTs")?,
                    ),
                    scheduler_config::ClientAuth::ProxyToken { url, cache_secs } => Box::new(
                        token_check::ProxyTokenCheck::new(url, cache_secs)
                            .context("failed to create proxy token checker")?,
                    ),
                };

                let scheduler = Scheduler::new();
                let http_scheduler = dist::http::Scheduler::new(
                    public_addr,
                    scheduler,
                    check_client_auth,
                    check_server_auth,
                );
                http_scheduler.start_with_ready(|| notifier.ready())
            })
        }

        Command::Server(server_config::Config {
            builder,
            cache_dir,
            public_addr,
            bind_address,
            scheduler_url,
            scheduler_auth,
            toolchain_cache_size,
        }) => {
            let cache_dir = private_cache_dir(&cache_dir)?;
            let builder: Box<dyn dist::BuilderIncoming> = match builder {
                #[cfg(not(target_os = "freebsd"))]
                server_config::BuilderType::Docker => {
                    Box::new(build::DockerBuilder::new().context("Docker builder failed to start")?)
                }
                #[cfg(not(target_os = "freebsd"))]
                server_config::BuilderType::Overlay {
                    bwrap_path,
                    build_dir,
                } => Box::new(
                    build::OverlayBuilder::new(bwrap_path, safe_parent("build_dir", &build_dir)?)
                        .context("Overlay builder failed to start")?,
                ),
                #[cfg(target_os = "freebsd")]
                server_config::BuilderType::Pot {
                    pot_fs_root,
                    clone_from,
                    pot_cmd,
                    pot_clone_args,
                } => Box::new(
                    build::PotBuilder::new(pot_fs_root, clone_from, pot_cmd, pot_clone_args)
                        .context("Pot builder failed to start")?,
                ),
                _ => bail!(
                    "Builder type `{}` not supported on this platform",
                    format!("{:?}", builder)
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                ),
            };

            let server_id = ServerId::new(public_addr);
            let scheduler_auth = match scheduler_auth {
                server_config::SchedulerAuth::Insecure => {
                    warn!("Server starting with DANGEROUSLY_INSECURE scheduler authentication");
                    create_server_token(server_id, INSECURE_DIST_SERVER_TOKEN)
                }
                server_config::SchedulerAuth::Token { token } => {
                    create_server_token(server_id, &token)
                }
                server_config::SchedulerAuth::JwtToken { token } => {
                    let token_server_id: ServerId =
                        dangerous_insecure_extract_jwt_server_token(&token)
                            .context("Could not decode scheduler auth jwt")?;
                    if token_server_id != server_id {
                        bail!(
                            "JWT server id ({:?}) did not match configured server id ({:?})",
                            token_server_id,
                            server_id
                        )
                    }
                    token
                }
            };

            let server = Server::new(builder, &cache_dir, toolchain_cache_size)
                .context("Failed to create sccache server instance")?;
            let http_server = dist::http::Server::new(
                public_addr,
                bind_address,
                scheduler_url.to_url(),
                scheduler_auth,
                server,
            )
            .context("Failed to create sccache HTTP server instance")?;
            match http_server.start()? {}
        }
    }
}

fn init_logging() {
    if env::var(sccache::LOGGING_ENV).is_ok() {
        let mut builder = env_logger::Builder::from_env(sccache::LOGGING_ENV);

        // Enable millisecond precision timestamps if SCCACHE_LOG_MILLIS is set
        if env::var("SCCACHE_LOG_MILLIS").is_ok() {
            builder.format_timestamp_millis();
        }

        match builder.try_init() {
            Ok(_) => (),
            Err(e) => panic!("Failed to initialize logging: {:?}", e),
        }
    }
}

const SERVER_REMEMBER_ERROR_TIMEOUT: Duration = Duration::from_secs(300);
const UNCLAIMED_PENDING_TIMEOUT: Duration = Duration::from_secs(300);
const UNCLAIMED_READY_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Copy, Clone)]
struct JobDetail {
    server_id: ServerId,
    state: JobState,
}

// To avoid deadlicking, make sure to do all locking at once (i.e. no further locking in a downward scope),
// in alphabetical order
pub struct Scheduler {
    // Build servers may survive a scheduler restart and retain pending job IDs.
    // Start each scheduler instance in a different ID range so a restarted
    // scheduler does not immediately reuse IDs still known to surviving servers.
    job_id_base: u64,
    job_count: AtomicUsize,

    // Currently running jobs, can never be Complete
    jobs: Mutex<BTreeMap<JobId, JobDetail>>,

    servers: Mutex<HashMap<ServerId, ServerDetails>>,
}

struct ServerDetails {
    jobs_assigned: HashSet<JobId>,
    // Jobs assigned that haven't seen a state change. Can only be pending
    // or ready.
    jobs_unclaimed: HashMap<JobId, Instant>,
    last_seen: Instant,
    last_error: Option<Instant>,
    num_cpus: usize,
    server_nonce: ServerNonce,
    job_authorizer: Box<dyn JobAuthorizer>,
}

impl Scheduler {
    pub fn new() -> Self {
        Self::with_job_id_base(OsRng.next_u64())
    }

    fn with_job_id_base(job_id_base: u64) -> Self {
        Scheduler {
            job_id_base,
            job_count: AtomicUsize::new(0),
            jobs: Mutex::new(BTreeMap::new()),
            servers: Mutex::new(HashMap::new()),
        }
    }

    fn next_job_id(&self) -> JobId {
        let job_count = self.job_count.fetch_add(1, Ordering::SeqCst) as u64;
        JobId(self.job_id_base.wrapping_add(job_count))
    }

    fn prune_servers(
        &self,
        servers: &mut MutexGuard<HashMap<ServerId, ServerDetails>>,
        jobs: &mut MutexGuard<BTreeMap<JobId, JobDetail>>,
    ) {
        let now = Instant::now();

        let mut dead_servers = Vec::new();

        for (&server_id, details) in servers.iter_mut() {
            if now.duration_since(details.last_seen) > dist::http::HEARTBEAT_TIMEOUT {
                dead_servers.push(server_id);
            }
        }

        for server_id in dead_servers {
            warn!(
                "Server {} appears to be dead, pruning it in the scheduler",
                server_id.addr()
            );
            let server_details = servers
                .remove(&server_id)
                .expect("server went missing from map");
            for job_id in server_details.jobs_assigned {
                warn!(
                    "Non-terminated job {} was cleaned up in server pruning",
                    job_id
                );
                // A job may be missing here if it failed to allocate
                // initially, so just warn if it's not present.
                if jobs.remove(&job_id).is_none() {
                    warn!(
                        "Non-terminated job {} assignment originally failed.",
                        job_id
                    );
                }
            }
        }
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

fn load_weight(job_count: usize, core_count: usize) -> f64 {
    // Infinity is a true "not eligible" sentinel. A finite synthetic load would couple
    // scheduler correctness to the current oversubscription policy: if that policy later
    // permits a higher legitimate jobs-per-core load, an unavailable worker could otherwise
    // rank ahead of an eligible one.
    if core_count == 0 {
        return f64::INFINITY;
    }

    // Oversubscribe cores just a little to make up for network and I/O latency. This formula is
    // not based on hard data but an extrapolation to high core counts of the conventional wisdom
    // that slightly more jobs than cores achieve the shortest compile time. Which is originally
    // about local compiles and this is over the network, so be slightly less conservative.
    let cores_plus_slack = core_count + 1 + core_count / 8;
    // Note >=, not >, because the question is "can we add another job"?
    if job_count >= cores_plus_slack {
        f64::INFINITY
    } else {
        job_count as f64 / core_count as f64
    }
}

impl SchedulerIncoming for Scheduler {
    fn handle_alloc_job(
        &self,
        requester: &dyn SchedulerOutgoing,
        tc: Toolchain,
    ) -> Result<AllocJobResult> {
        let (job_id, server_id, auth) = {
            // LOCKS
            let mut servers = self.servers.lock().expect("servers lock poisoned");

            let res = {
                let mut best = None;
                let mut best_err = None;
                let mut best_load = f64::INFINITY;
                let now = Instant::now();
                for (&server_id, details) in servers.iter_mut() {
                    let load = load_weight(details.jobs_assigned.len(), details.num_cpus);

                    if let Some(last_error) = details.last_error {
                        if load.is_finite() {
                            if now.duration_since(last_error) > SERVER_REMEMBER_ERROR_TIMEOUT {
                                details.last_error = None;
                            }
                            match best_err {
                                Some((
                                    _,
                                    &mut ServerDetails {
                                        last_error: Some(best_last_err),
                                        ..
                                    },
                                )) => {
                                    if last_error < best_last_err {
                                        trace!(
                                            "Selected {:?}, its most recent error is {:?} ago",
                                            server_id,
                                            now - last_error
                                        );
                                        best_err = Some((server_id, details));
                                    }
                                }
                                _ => {
                                    trace!(
                                        "Selected {:?}, its most recent error is {:?} ago",
                                        server_id,
                                        now - last_error
                                    );
                                    best_err = Some((server_id, details));
                                }
                            }
                        }
                    } else if load < best_load {
                        best = Some((server_id, details));
                        trace!("Selected {:?} as the server with the best load", server_id);
                        best_load = load;
                        if load == 0f64 {
                            break;
                        }
                    }
                }

                // Assign the job to our best choice
                if let Some((server_id, server_details)) = best.or(best_err) {
                    let job_id = self.next_job_id();
                    assert!(server_details.jobs_assigned.insert(job_id));
                    assert!(
                        server_details
                            .jobs_unclaimed
                            .insert(job_id, Instant::now())
                            .is_none()
                    );

                    info!(
                        "Job {} created and will be assigned to server {:?}",
                        job_id, server_id
                    );
                    let auth = server_details
                        .job_authorizer
                        .generate_token(job_id)
                        .context("Could not create an auth token for this job")?;
                    Some((job_id, server_id, auth))
                } else {
                    None
                }
            };

            if let Some(res) = res {
                res
            } else {
                let msg = format!(
                    "Insufficient capacity across {} available servers",
                    servers.len()
                );
                return Ok(AllocJobResult::Fail { msg });
            }
        };
        let AssignJobResult {
            state,
            need_toolchain,
        } = requester
            .do_assign_job(server_id, job_id, tc, auth.clone())
            .with_context(|| {
                // LOCKS
                let mut servers = self.servers.lock().expect("servers lock poisoned");
                if let Some(entry) = servers.get_mut(&server_id) {
                    entry.last_error = Some(Instant::now());
                    entry.jobs_unclaimed.remove(&job_id);
                    if !entry.jobs_assigned.remove(&job_id) {
                        "assign job failed and job not known to the server"
                    } else {
                        "assign job failed, job un-assigned from the server"
                    }
                } else {
                    "assign job failed and server not known"
                }
            })?;
        {
            // LOCKS
            let mut jobs = self.jobs.lock().expect("jobs lock poisoned");
            let servers = self.servers.lock().expect("servers lock poisoned");

            if !servers
                .get(&server_id)
                .is_some_and(|details| details.jobs_assigned.contains(&job_id))
            {
                let msg = format!(
                    "Job {} assignment was cleaned up before allocation completed",
                    job_id
                );
                warn!("{}", msg);
                return Ok(AllocJobResult::Fail { msg });
            }

            info!(
                "Job {} successfully assigned and saved with state {:?}",
                job_id, state
            );
            assert!(
                jobs.insert(job_id, JobDetail { server_id, state })
                    .is_none()
            );
        }
        let job_alloc = JobAlloc {
            auth,
            job_id,
            server_id,
        };
        Ok(AllocJobResult::Success {
            job_alloc,
            need_toolchain,
        })
    }

    fn handle_heartbeat_server(
        &self,
        server_id: ServerId,
        server_nonce: ServerNonce,
        num_cpus: usize,
        job_authorizer: Box<dyn JobAuthorizer>,
    ) -> Result<HeartbeatServerResult> {
        // LOCKS
        let mut jobs = self.jobs.lock().expect("jobs lock poisoned");
        let mut servers = self.servers.lock().expect("servers lock poisoned");

        self.prune_servers(&mut servers, &mut jobs);

        match servers.get_mut(&server_id) {
            Some(ref mut details) if details.server_nonce == server_nonce => {
                let now = Instant::now();
                details.last_seen = now;
                details.num_cpus = num_cpus;

                let mut stale_jobs = Vec::new();
                for (&job_id, &last_seen) in details.jobs_unclaimed.iter() {
                    if now.duration_since(last_seen) < UNCLAIMED_READY_TIMEOUT {
                        continue;
                    }
                    if let Some(detail) = jobs.get(&job_id) {
                        match detail.state {
                            JobState::Ready => {
                                stale_jobs.push(job_id);
                            }
                            JobState::Pending => {
                                if now.duration_since(last_seen) > UNCLAIMED_PENDING_TIMEOUT {
                                    stale_jobs.push(job_id);
                                }
                            }
                            state => {
                                warn!("Invalid unclaimed job state for {}: {}", job_id, state);
                            }
                        }
                    } else {
                        warn!("Unknown stale job {}", job_id);
                        stale_jobs.push(job_id);
                    }
                }

                if !stale_jobs.is_empty() {
                    warn!(
                        "The following stale jobs will be de-allocated: {:?}",
                        stale_jobs
                    );

                    for job_id in stale_jobs {
                        if !details.jobs_assigned.remove(&job_id) {
                            warn!(
                                "Stale job for server {} not assigned: {}",
                                server_id.addr(),
                                job_id
                            );
                        }
                        if details.jobs_unclaimed.remove(&job_id).is_none() {
                            warn!(
                                "Unknown stale job for server {}: {}",
                                server_id.addr(),
                                job_id
                            );
                        }
                        if jobs.remove(&job_id).is_none() {
                            warn!(
                                "Unknown stale job for server {}: {}",
                                server_id.addr(),
                                job_id
                            );
                        }
                    }
                }

                return Ok(HeartbeatServerResult { is_new: false });
            }
            Some(ref mut details) if details.server_nonce != server_nonce => {
                for job_id in details.jobs_assigned.iter() {
                    if jobs.remove(job_id).is_none() {
                        warn!(
                            "Unknown job found when replacing server {}: {}",
                            server_id.addr(),
                            job_id
                        );
                    }
                }
            }
            _ => (),
        }
        info!("Registered new server {:?}", server_id);
        servers.insert(
            server_id,
            ServerDetails {
                last_seen: Instant::now(),
                last_error: None,
                jobs_assigned: HashSet::new(),
                jobs_unclaimed: HashMap::new(),
                num_cpus,
                server_nonce,
                job_authorizer,
            },
        );
        Ok(HeartbeatServerResult { is_new: true })
    }

    fn handle_update_job_state(
        &self,
        job_id: JobId,
        server_id: ServerId,
        job_state: JobState,
    ) -> Result<UpdateJobStateResult> {
        // LOCKS
        let mut jobs = self.jobs.lock().expect("jobs lock poisoned");
        let mut servers = self.servers.lock().expect("servers lock poisoned");

        if let btree_map::Entry::Occupied(mut entry) = jobs.entry(job_id) {
            let job_detail = entry.get();
            if job_detail.server_id != server_id {
                bail!(
                    "Job id {} is not registered on server {:?}",
                    job_id,
                    server_id
                )
            }

            let now = Instant::now();
            let mut server_details = servers.get_mut(&server_id);
            if let Some(ref mut details) = server_details {
                details.last_seen = now;
            }

            match (job_detail.state, job_state) {
                (JobState::Pending, JobState::Ready) => entry.get_mut().state = job_state,
                (JobState::Ready, JobState::Started) => {
                    if let Some(details) = server_details {
                        details.jobs_unclaimed.remove(&job_id);
                    } else {
                        warn!("Job state updated, but server is not known to scheduler");
                    }
                    entry.get_mut().state = job_state;
                }
                (JobState::Started, JobState::Complete) => {
                    let (job_id, _) = entry.remove_entry();
                    if let Some(entry) = server_details {
                        assert!(entry.jobs_assigned.remove(&job_id));
                    } else {
                        bail!("Job was marked as finished, but server is not known to scheduler")
                    }
                }
                (from, to) => bail!("Invalid job state transition from {} to {}", from, to),
            }
            info!("Job {} updated state to {:?}", job_id, job_state);
        } else {
            bail!("Unknown job")
        }
        Ok(UpdateJobStateResult::Success)
    }

    fn handle_status(&self) -> Result<SchedulerStatusResult> {
        // LOCKS
        let mut jobs = self.jobs.lock().expect("jobs lock poisoned");
        let mut servers = self.servers.lock().expect("servers lock poisoned");

        self.prune_servers(&mut servers, &mut jobs);

        Ok(SchedulerStatusResult {
            num_servers: servers.len(),
            num_cpus: servers.values().map(|v| v.num_cpus).sum(),
            in_progress: jobs.len(),
        })
    }
}

pub struct Server {
    builder: Box<dyn BuilderIncoming>,
    cache: Mutex<TcCache>,
    job_toolchains: Mutex<HashMap<JobId, Toolchain>>,
}

impl Server {
    pub fn new(
        builder: Box<dyn BuilderIncoming>,
        cache_dir: &Path,
        toolchain_cache_size: u64,
    ) -> Result<Server> {
        let cache = TcCache::new(&cache_dir.join("tc"), toolchain_cache_size)
            .context("Failed to create toolchain cache")?;
        Ok(Server {
            builder,
            cache: Mutex::new(cache),
            job_toolchains: Mutex::new(HashMap::new()),
        })
    }
}

impl ServerIncoming for Server {
    fn handle_assign_job(&self, job_id: JobId, tc: Toolchain) -> Result<AssignJobResult> {
        let need_toolchain = !self
            .cache
            .lock()
            .expect("cache lock poisoned")
            .contains_toolchain(&tc);
        assert!(
            self.job_toolchains
                .lock()
                .expect("job toolchains lock poisoned")
                .insert(job_id, tc)
                .is_none()
        );
        let state = if need_toolchain {
            JobState::Pending
        } else {
            // TODO: can start prepping the build environment now
            JobState::Ready
        };
        Ok(AssignJobResult {
            state,
            need_toolchain,
        })
    }
    fn handle_submit_toolchain(
        &self,
        requester: &dyn ServerOutgoing,
        job_id: JobId,
        tc_rdr: ToolchainReader,
    ) -> Result<SubmitToolchainResult> {
        requester
            .do_update_job_state(job_id, JobState::Ready)
            .context("Updating job state failed")?;
        // TODO: need to lock the toolchain until the container has started
        // TODO: can start prepping container
        let tc = match self
            .job_toolchains
            .lock()
            .expect("job toolchains lock poisoned")
            .get(&job_id)
            .cloned()
        {
            Some(tc) => tc,
            None => return Ok(SubmitToolchainResult::JobNotFound),
        };
        let mut cache = self.cache.lock().expect("cache lock poisoned");
        // TODO: this returns before reading all the data, is that valid?
        if cache.contains_toolchain(&tc) {
            return Ok(SubmitToolchainResult::Success);
        }
        Ok(cache
            .insert_with(&tc, |mut file| {
                io::copy(&mut { tc_rdr }, &mut file).map(|_| ())
            })
            .map(|_| SubmitToolchainResult::Success)
            .unwrap_or(SubmitToolchainResult::CannotCache))
    }
    fn handle_run_job(
        &self,
        requester: &dyn ServerOutgoing,
        job_id: JobId,
        command: CompileCommand,
        outputs: Vec<String>,
        inputs_rdr: InputsReader,
    ) -> Result<RunJobResult> {
        requester
            .do_update_job_state(job_id, JobState::Started)
            .context("Updating job state failed")?;
        let tc = self
            .job_toolchains
            .lock()
            .expect("job toolchains lock poisoned")
            .remove(&job_id);
        let res = match tc {
            None => Ok(RunJobResult::JobNotFound),
            Some(tc) => {
                match self
                    .builder
                    .run_build(tc, command, outputs, inputs_rdr, &self.cache)
                {
                    Err(e) => Err(e.context("run build failed")),
                    Ok(res) => Ok(RunJobResult::Complete(JobComplete {
                        output: res.output,
                        outputs: res.outputs,
                    })),
                }
            }
        };
        requester
            .do_update_job_state(job_id, JobState::Complete)
            .context("Updating job state failed")?;
        res
    }
}

// The server runs as root and follows paths inside cache_dir and build_dir, so
// check every directory and symlink on the way to them, creating missing parents
// as we go. Returns the resolved path: callers must use what was checked.
fn safe_parent(what: &str, dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    let euid = nix::unistd::geteuid().as_raw();
    let check = |path: &Path, meta: &std::fs::Metadata| -> Result<()> {
        let others_can_write =
            !meta.is_symlink() && meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0;
        if (meta.uid() != 0 && meta.uid() != euid) || others_can_write {
            bail!(
                "{what} {} is inside {}, which another user can modify",
                dir.display(),
                path.display()
            );
        }
        Ok(())
    };

    let name = dir
        .file_name()
        .with_context(|| format!("{what} {} has no file name", dir.display()))?;
    let absolute =
        std::path::absolute(dir).with_context(|| format!("Failed to resolve {}", dir.display()))?;
    let mut todo: Vec<std::ffi::OsString> = absolute
        .parent()
        .unwrap_or(Path::new("/"))
        .components()
        .rev()
        .map(|c| c.as_os_str().to_owned())
        .collect();
    let mut resolved = PathBuf::new();
    let mut links = 0;
    while let Some(component) = todo.pop() {
        if component == "." {
            continue;
        }
        if component == ".." {
            resolved.pop();
            continue;
        }
        let path = resolved.join(&component);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                std::fs::DirBuilder::new()
                    .mode(0o755)
                    .create(&path)
                    .with_context(|| format!("Failed to create {}", path.display()))?;
                // Not left to the umask: the build user has to get through.
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                    .with_context(|| format!("Failed to set the mode of {}", path.display()))?;
                std::fs::symlink_metadata(&path)
                    .with_context(|| format!("Failed to stat {}", path.display()))?
            }
            Err(e) => return Err(e).with_context(|| format!("Failed to stat {}", path.display())),
        };
        check(&path, &meta)?;
        if meta.is_symlink() {
            links += 1;
            if links > 40 {
                bail!("{what} {}: too many levels of symlinks", dir.display());
            }
            let target = std::fs::read_link(&path)
                .with_context(|| format!("Failed to read {}", path.display()))?;
            // An absolute target starts again from the root.
            todo.extend(target.components().rev().map(|c| c.as_os_str().to_owned()));
        } else {
            resolved = path;
        }
    }
    Ok(resolved.join(name))
}

// cache_dir itself must also be a real directory that only we can write to:
// the server used to adopt whatever was there, e.g. under /tmp.
fn private_cache_dir(dir: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};

    let dir = safe_parent("cache_dir", dir)?;
    match std::fs::DirBuilder::new().mode(0o700).create(&dir) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => {
            return Err(e).with_context(|| format!("Failed to create {}", dir.display()));
        }
        _ => {}
    }
    let meta = std::fs::symlink_metadata(&dir)
        .with_context(|| format!("Failed to stat {}", dir.display()))?;
    if !meta.is_dir() {
        bail!(
            "cache_dir {} is not a directory (a symlink is not followed: point cache_dir \
             at its target)",
            dir.display()
        );
    }
    let euid = nix::unistd::geteuid().as_raw();
    if meta.uid() != euid {
        bail!(
            "cache_dir {} is owned by uid {}, expected {}",
            dir.display(),
            meta.uid(),
            euid
        );
    }
    if meta.mode() & 0o022 != 0 {
        bail!(
            "cache_dir {} is writable by other users (mode {:o})",
            dir.display(),
            meta.mode() & 0o7777
        );
    }
    Ok(dir)
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;

    #[test]
    fn scheduler_instances_namespace_job_ids() {
        let scheduler0 = Scheduler::with_job_id_base(0x1000);
        let scheduler1 = Scheduler::with_job_id_base(0x2000);

        assert_eq!(scheduler0.next_job_id(), JobId(0x1000));
        assert_eq!(scheduler0.next_job_id(), JobId(0x1001));
        assert_eq!(scheduler1.next_job_id(), JobId(0x2000));

        let wrapping = Scheduler::with_job_id_base(u64::MAX - 1);
        assert_eq!(wrapping.next_job_id(), JobId(u64::MAX - 1));
        assert_eq!(wrapping.next_job_id(), JobId(u64::MAX));
        assert_eq!(wrapping.next_job_id(), JobId(0));
    }

    #[test]
    fn ineligible_load_weights_are_infinite() {
        assert!(load_weight(0, 0).is_infinite());

        let cores = 8;
        let cores_plus_slack = cores + 1 + cores / 8;
        assert!(load_weight(cores_plus_slack - 1, cores).is_finite());
        assert!(load_weight(cores_plus_slack, cores).is_infinite());
    }

    struct TestJobAuthorizer;

    impl JobAuthorizer for TestJobAuthorizer {
        fn generate_token(&self, _job_id: JobId) -> Result<String> {
            Ok(String::new())
        }

        fn verify_token(&self, _job_id: JobId, _token: &str) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn zero_cpu_heartbeat_removes_server_capacity() {
        let scheduler = Scheduler::new();
        let server_id: ServerId = "127.0.0.1:10502".parse().unwrap();
        let server_nonce = ServerNonce::new();

        let first = scheduler
            .handle_heartbeat_server(
                server_id,
                server_nonce.clone(),
                4,
                Box::new(TestJobAuthorizer),
            )
            .unwrap();
        assert!(first.is_new);

        let update = scheduler
            .handle_heartbeat_server(
                server_id,
                server_nonce.clone(),
                0,
                Box::new(TestJobAuthorizer),
            )
            .unwrap();
        assert!(!update.is_new);

        let requester = ReapDuringAssign {
            scheduler: &scheduler,
            server_id,
            server_nonce,
        };
        let allocation = scheduler
            .handle_alloc_job(
                &requester,
                Toolchain {
                    archive_id: "test-toolchain".to_owned(),
                },
            )
            .unwrap();
        assert!(matches!(allocation, AllocJobResult::Fail { .. }));

        // If assignment had been attempted, ReapDuringAssign would heartbeat the
        // worker back to one CPU. Capacity must remain at zero.
        let servers = scheduler.servers.lock().unwrap();
        assert_eq!(servers.get(&server_id).unwrap().num_cpus, 0);
    }

    #[test]
    fn errored_zero_capacity_server_is_not_used_as_fallback() {
        let scheduler = Scheduler::new();
        let server_id: ServerId = "127.0.0.1:10503".parse().unwrap();
        let server_nonce = ServerNonce::new();

        scheduler
            .handle_heartbeat_server(server_id, server_nonce, 0, Box::new(TestJobAuthorizer))
            .unwrap();
        scheduler
            .servers
            .lock()
            .unwrap()
            .get_mut(&server_id)
            .unwrap()
            .last_error = Some(Instant::now());

        struct PanicOnAssign;
        impl SchedulerOutgoing for PanicOnAssign {
            fn do_assign_job(
                &self,
                _server_id: ServerId,
                _job_id: JobId,
                _tc: Toolchain,
                _auth: String,
            ) -> Result<AssignJobResult> {
                panic!("ineligible errored server must not be used as allocation fallback")
            }
        }

        let allocation = scheduler
            .handle_alloc_job(
                &PanicOnAssign,
                Toolchain {
                    archive_id: "test-toolchain".to_owned(),
                },
            )
            .unwrap();
        assert!(matches!(allocation, AllocJobResult::Fail { .. }));
    }

    struct ReapDuringAssign<'a> {
        scheduler: &'a Scheduler,
        server_id: ServerId,
        server_nonce: ServerNonce,
    }

    impl SchedulerOutgoing for ReapDuringAssign<'_> {
        fn do_assign_job(
            &self,
            server_id: ServerId,
            job_id: JobId,
            _tc: Toolchain,
            _auth: String,
        ) -> Result<AssignJobResult> {
            assert_eq!(server_id, self.server_id);

            {
                let mut servers = self.scheduler.servers.lock().unwrap();
                let details = servers.get_mut(&server_id).unwrap();
                *details.jobs_unclaimed.get_mut(&job_id).unwrap() = Instant::now()
                    .checked_sub(UNCLAIMED_PENDING_TIMEOUT + Duration::from_secs(1))
                    .unwrap();
            }

            let heartbeat = self.scheduler.handle_heartbeat_server(
                server_id,
                self.server_nonce.clone(),
                1,
                Box::new(TestJobAuthorizer),
            )?;
            assert!(!heartbeat.is_new);

            Ok(AssignJobResult {
                state: JobState::Pending,
                need_toolchain: false,
            })
        }
    }

    #[test]
    fn allocation_fails_if_assignment_is_cleaned_up() {
        let scheduler = Scheduler::new();
        let server_id: ServerId = "127.0.0.1:10501".parse().unwrap();
        let server_nonce = ServerNonce::new();

        scheduler
            .handle_heartbeat_server(
                server_id,
                server_nonce.clone(),
                1,
                Box::new(TestJobAuthorizer),
            )
            .unwrap();

        let requester = ReapDuringAssign {
            scheduler: &scheduler,
            server_id,
            server_nonce,
        };
        let allocation = scheduler
            .handle_alloc_job(
                &requester,
                Toolchain {
                    archive_id: "test-toolchain".to_owned(),
                },
            )
            .unwrap();

        assert!(matches!(allocation, AllocJobResult::Fail { .. }));
        assert!(scheduler.jobs.lock().unwrap().is_empty());

        let servers = scheduler.servers.lock().unwrap();
        let details = servers.get(&server_id).unwrap();
        assert!(details.jobs_assigned.is_empty());
        assert!(details.jobs_unclaimed.is_empty());
    }
}

#[cfg(test)]
mod jwt_tests {
    use super::*;

    #[test]
    fn jwt_server_token_round_trip() {
        let server_id: ServerId = "127.0.0.1:10501".parse().unwrap();
        let header = jwt::Header::new(jwt::Algorithm::HS256);
        let token = create_jwt_server_token(server_id, &header, b"key").unwrap();
        let validation = jwt_server_token_validation();

        assert_eq!(
            check_jwt_server_token(&token, b"key", &validation),
            Some(server_id)
        );
        assert_eq!(check_jwt_server_token(&token, b"other", &validation), None);
        let tampered = token_check::tamper_jwt_signature(&token);
        assert_eq!(check_jwt_server_token(&tampered, b"key", &validation), None);
        assert_eq!(
            dangerous_insecure_extract_jwt_server_token(&tampered).unwrap(),
            server_id
        );
    }
}

#[cfg(test)]
mod private_cache_dir_tests {
    use super::{private_cache_dir, safe_parent};
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn chmod(path: &std::path::Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    // tempdir's mode depends on the umask, and a group-writable parent is refused.
    fn private_tempdir() -> tempfile::TempDir {
        let td = tempfile::tempdir().unwrap();
        chmod(td.path(), 0o700);
        td
    }

    #[test]
    fn creates_a_missing_dir_private() {
        let td = private_tempdir();
        let dir = td.path().join("a").join("toolchains");
        let resolved = private_cache_dir(&dir).unwrap();
        assert_eq!(resolved, dir.canonicalize().unwrap());
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        // Parents are ordinary directories, so other dirs can live next to it.
        let mode = std::fs::metadata(td.path().join("a"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
        // A second start adopts the directory it created.
        private_cache_dir(&dir).unwrap();
    }

    #[test]
    fn refuses_a_symlink() {
        let td = private_tempdir();
        let target = td.path().join("target");
        std::fs::create_dir(&target).unwrap();
        chmod(&target, 0o700);
        let link = td.path().join("toolchains");
        symlink(&target, &link).unwrap();
        let err = private_cache_dir(&link).unwrap_err().to_string();
        assert!(err.contains("is not a directory"), "{err}");
        // A trailing slash would make lstat follow the link.
        let mut with_slash = link.into_os_string();
        with_slash.push("/");
        let err = private_cache_dir(with_slash.as_ref())
            .unwrap_err()
            .to_string();
        assert!(err.contains("is not a directory"), "{err}");
    }

    #[test]
    fn refuses_a_dir_others_can_write() {
        let td = private_tempdir();
        let dir = td.path().join("toolchains");
        std::fs::create_dir(&dir).unwrap();
        chmod(&dir, 0o777);
        let err = private_cache_dir(&dir).unwrap_err().to_string();
        assert!(err.contains("writable by other users"), "{err}");
    }

    #[test]
    fn refuses_a_dir_in_a_parent_others_can_write() {
        let td = private_tempdir();
        let parent = td.path().join("shared");
        std::fs::create_dir(&parent).unwrap();
        chmod(&parent, 0o777);
        let err = private_cache_dir(&parent.join("a").join("toolchains"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("which another user can modify"), "{err}");
        // Nothing is created in there before the check.
        assert!(!parent.join("a").exists());
        // The sticky bit, as on /tmp, stops others from renaming our directory.
        chmod(&parent, 0o1777);
        private_cache_dir(&parent.join("toolchains")).unwrap();
    }

    // A symlink another user planted is refused even if it leads somewhere safe:
    // with build_dir = /tmp/x/build, /tmp/x -> /etc would make us delete /etc/build.
    #[test]
    fn refuses_a_symlinked_parent_owned_by_someone_else() {
        if !nix::unistd::geteuid().is_root() {
            // Only root can give a symlink to another user
            return;
        }
        let td = private_tempdir();
        let target = td.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = td.path().join("link");
        symlink(&target, &link).unwrap();
        std::os::unix::fs::lchown(&link, Some(65534), Some(65534)).unwrap();
        let err = private_cache_dir(&link.join("toolchains"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("which another user can modify"), "{err}");
        assert!(!target.join("toolchains").exists());
        // Ours is fine.
        std::os::unix::fs::lchown(&link, Some(0), Some(0)).unwrap();
        private_cache_dir(&link.join("toolchains")).unwrap();

        // Also further down a chain of links that starts with one of ours.
        let first = td.path().join("first");
        symlink(&link, &first).unwrap();
        std::os::unix::fs::lchown(&link, Some(65534), Some(65534)).unwrap();
        let err = private_cache_dir(&first.join("other"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("which another user can modify"), "{err}");
        assert!(!target.join("other").exists());
    }

    #[test]
    fn follows_relative_symlinks_and_refuses_loops() {
        let td = private_tempdir();
        std::fs::create_dir_all(td.path().join("real").join("sub")).unwrap();
        chmod(&td.path().join("real"), 0o755);
        chmod(&td.path().join("real").join("sub"), 0o755);
        symlink("real/sub/..", td.path().join("rel")).unwrap();
        let resolved = private_cache_dir(&td.path().join("rel").join("toolchains")).unwrap();
        assert_eq!(
            resolved,
            td.path().canonicalize().unwrap().join("real/toolchains")
        );

        symlink("loop", td.path().join("loop")).unwrap();
        let err = private_cache_dir(&td.path().join("loop").join("toolchains"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("too many levels of symlinks"), "{err}");
    }

    #[test]
    fn refuses_a_dir_owned_by_someone_else() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let err = private_cache_dir(std::path::Path::new("/usr"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("is owned by uid"), "{err}");
    }

    #[test]
    fn build_dir_parent_is_created() {
        let td = private_tempdir();
        let build_dir = td.path().join("var").join("build");
        let resolved = safe_parent("build_dir", &build_dir).unwrap();
        assert_eq!(
            resolved,
            td.path().canonicalize().unwrap().join("var/build")
        );
        assert!(td.path().join("var").is_dir());
        assert!(!build_dir.exists());
    }
}
