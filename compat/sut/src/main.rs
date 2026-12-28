// Copyright 2026 RustFS Team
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

//! The external-suite system under test: the filesystem reference backend behind a real listener.
//!
//! Responsible for: parsing the command line, assembling `rustfs-gateway-fs` into a signed S3
//! endpoint that any third-party SDK or external suite can be pointed at — plaintext always, and
//! optionally a second, encrypted listener serving the very same service — publishing the
//! operation set that endpoint really registers, and recording one wire-evidence line per served
//! request.
//! NOT responsible for: production durability, the TLS handshake itself (`rustfs-gateway-server`),
//! deciding whether a scenario passed, or fixing any gap a client finds — a matrix failure is fixed
//! in the issue that owns the operation.
//! Upstream: `ci/compat/run_matrix.sh` and `ci/lib/sut.sh`, which start it before any driver or
//! suite runs.
//! Downstream: the drivers under `compat/drivers/**`, `ci/compat/report.py`, and the Ceph s3-tests
//! runner in `ci/s3tests/run.sh`.
//!
//! ```text
//! compat-sut --data <dir> --port 9100 --probe-log <path>
//! compat-sut --data <dir> --port 9100 --accept-minio-client-checksum-omissions
//! compat-sut --data <dir> --access-key MAIN --secret-key ... --owner-id s3gate-main \
//!            --alt-access-key ALT --alt-secret-key ... --alt-owner-id s3gate-alt \
//!            --tenant-access-key TENANT --tenant-secret-key ... --tenant-owner-id s3gate-tenant \
//!            --lc-debug-interval 10
//! compat-sut --data <dir> --port 9100 --tls-port 9443 --tls-self-signed <ca.pem> [--tls-san <name>]
//! compat-sut --data <dir> --port 9100 --tls-port 9443 --tls-cert <chain.pem> --tls-key <key.pem>
//! compat-sut --data <dir> --port 9100 --corpus-record <file.jsonl> --corpus-src <src>   # corpus-record builds
//! compat-sut --data <dir> --port 9100 --server-domains s3.example.com:9100,s3.local   # RUSTFS_SERVER_DOMAINS
//! compat-sut --data <dir> --port 9100 --register-only ListBuckets   # every other operation is 501
//! compat-sut --external http://127.0.0.1:9000 --port 9100 --probe-log <path> [--tls-port 9443 --tls-self-signed <ca.pem>]
//! compat-sut --print-capabilities
//! ```
//!
//! `--external` starts no backend at all: the listeners forward every request, unchanged, to an S3
//! endpoint started elsewhere (a RustFS candidate, rustfs/backlog#2776) and record what crossed
//! them, so the client matrix and mint grade an external endpoint from the same wire evidence as
//! the launcher's own (`crate::forward`, rustfs/backlog#2758).
//!
//! Some client behaviour exists only over TLS — botocore's `STREAMING-UNSIGNED-PAYLOAD-TRAILER`
//! uploads, and every test of MinIO mint's `aws-sdk-java-v2` suite (rustfs/gateway#719) — so the
//! encrypted listener is what makes those measurable. Plaintext stays on `--port` either way, so
//! nothing that already points at it changes.

mod clock;
mod corpus;
mod forward;
mod identity;
mod logging;
mod ownership;
mod partial;
mod policy_authorizer;
mod probe;
mod service;
mod storage_names;
mod tls;
mod transport;

use std::env;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustfs_gateway_fs::FsBackend;
use rustfs_gateway_server::{RunningServer, Server, ServerConfig, ShutdownReport, TlsHandle};

use crate::forward::{Forward, Upstream};
use crate::identity::{AccountArgs, Accounts};
use crate::ownership::BucketOwners;
use crate::probe::{ProbeLog, ProbeService};
use crate::service::{build_service, capability_names};
use crate::tls::{TlsArgs, TlsListener, TlsSource};
use crate::transport::DeclareTransport;

/// Everything the launcher accepts. There are no defaults for the **second** credential pair on
/// purpose: a matrix run whose driver and whose server disagree about the secret fails as
/// `SignatureDoesNotMatch` for every scenario at once, and a shared default is the easiest way to
/// arrive there — while a second identity that exists by default would let a cross-account case
/// pass without anybody having configured the distinction it measures.
pub(crate) struct Options {
    pub(crate) data: PathBuf,
    pub(crate) address: SocketAddr,
    pub(crate) accounts: Accounts,
    pub(crate) region: String,
    /// Explicit whole-second UTC time for authentication and reference storage.
    pub(crate) fixed_time: Option<i64>,
    pub(crate) probe_log: Option<PathBuf>,
    /// How long one lifecycle day and one automatic sweep last. `None` leaves the reference
    /// backend's 24-hour cadence alone and starts no sweeper, which is what a matrix run wants and
    /// what a lifecycle suite cannot use.
    pub(crate) lifecycle_debug_interval: Option<Duration>,
    /// The optional encrypted listener, on the same host as the plaintext one.
    pub(crate) tls: Option<TlsListener>,
    /// Corpus recording, when `--corpus-record` asked for it (rustfs/backlog#1763).
    pub(crate) corpus: Option<CorpusRecording>,
    /// The virtual-hosted domains, as RustFS reads `RUSTFS_SERVER_DOMAINS` (rustfs/gateway#1136):
    /// comma-separated, each with an optional port. Empty reads every request path-style.
    pub(crate) server_domains: Vec<String>,
    /// `--external <url>`: serve no backend and forward every request to this endpoint instead.
    pub(crate) external: Option<Upstream>,
    /// `--register-only <names>`: register exactly these operations of the reference backend.
    pub(crate) register_only: Option<Vec<String>>,
    /// `--accept-minio-client-checksum-omissions`: let the MinIO client waiver skip a required body
    /// checksum on policy and versioning writes (rustfs/gateway#1971). Off unless asked for.
    pub(crate) accept_minio_client_checksum_omissions: bool,
}

/// The flags that configure the backend, which `--external` does not start. Given beside it, each
/// would be a precondition the endpoint never saw, so each is refused by name.
const BACKEND_FLAGS: &[&str] = &[
    "--data",
    "--access-key",
    "--secret-key",
    "--owner-id",
    "--display-name",
    "--alt-access-key",
    "--alt-secret-key",
    "--alt-owner-id",
    "--alt-display-name",
    "--tenant-access-key",
    "--tenant-secret-key",
    "--tenant-owner-id",
    "--tenant-display-name",
    "--lc-debug-interval",
    "--region",
    "--corpus-record",
    "--corpus-src",
    "--server-domains",
    "--register-only",
    "--fixed-time",
    "--accept-minio-client-checksum-omissions",
];

/// Parses `--register-only`'s comma-separated list against the reference backend's registry.
fn register_only_names(raw: &str) -> Result<Vec<String>, io::Error> {
    let invalid = |why: String| io::Error::new(io::ErrorKind::InvalidInput, format!("--register-only: {why}"));
    let mut names: Vec<String> = Vec::new();
    for name in raw.split(',').map(str::trim) {
        if !partial::REGISTRABLE.contains(&name) {
            return Err(invalid(format!("{name:?} is not an operation the reference backend registers")));
        }
        if names.iter().any(|seen| seen == name) {
            return Err(invalid(format!("{name} is named twice")));
        }
        names.push(name.to_owned());
    }
    Ok(names)
}

/// Where recorded requests go and which suite produced them. Both are required together: an entry
/// without a provenance source is refused by the corpus, so a recording without one is refused
/// here, before anything is served.
pub(crate) struct CorpusRecording {
    pub(crate) output: PathBuf,
    pub(crate) src: String,
}

fn parse_options<I, S>(arguments: I) -> Result<Options, io::Error>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut data = PathBuf::from(".");
    let mut region = "us-east-1".to_owned();
    let mut probe_log = None;
    let mut host = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut port = 9100_u16;
    let mut primary = AccountArgs::default();
    let mut secondary = AccountArgs::default();
    let mut tenant = AccountArgs::default();
    let mut lifecycle_debug_interval = None;
    let mut tls = TlsArgs::default();
    let mut corpus_output = None;
    let mut corpus_src = None;
    let mut server_domains = Vec::new();
    let mut external = None;
    let mut register_only = None;
    let mut fixed_time = None;
    let mut accept_minio_client_checksum_omissions = false;
    let mut backend_flags_given: Vec<&'static str> = Vec::new();
    let mut arguments = arguments.into_iter();
    while let Some(argument) = arguments.next() {
        if let Some(flag) = BACKEND_FLAGS.iter().find(|flag| **flag == argument.as_ref())
            && !backend_flags_given.contains(flag)
        {
            backend_flags_given.push(flag);
        }
        let mut value = || -> Result<String, io::Error> {
            arguments
                .next()
                .map(|found| found.as_ref().to_owned())
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "an option is missing its value"))
        };
        match argument.as_ref() {
            "--data" => data = PathBuf::from(value()?),
            "--host" => {
                host = value()?
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "--host requires an IP address"))?;
            }
            "--port" => {
                port = value()?
                    .parse()
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "--port requires a number"))?;
            }
            "--access-key" => primary.access_key = Some(value()?),
            "--secret-key" => primary.secret_key = Some(value()?),
            "--owner-id" => primary.owner_id = Some(value()?),
            "--display-name" => primary.display_name = Some(value()?),
            "--alt-access-key" => secondary.access_key = Some(value()?),
            "--alt-secret-key" => secondary.secret_key = Some(value()?),
            "--alt-owner-id" => secondary.owner_id = Some(value()?),
            "--alt-display-name" => secondary.display_name = Some(value()?),
            "--tenant-access-key" => tenant.access_key = Some(value()?),
            "--tenant-secret-key" => tenant.secret_key = Some(value()?),
            "--tenant-owner-id" => tenant.owner_id = Some(value()?),
            "--tenant-display-name" => tenant.display_name = Some(value()?),
            "--lc-debug-interval" => {
                let seconds: u64 = value()?.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, "--lc-debug-interval requires a number of seconds")
                })?;
                if seconds == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--lc-debug-interval must be at least one second; a zero-length day would make every \
                         object immediately eligible and every lifecycle assertion unfalsifiable",
                    ));
                }
                lifecycle_debug_interval = Some(Duration::from_secs(seconds));
            }
            "--region" => region = value()?,
            "--probe-log" => probe_log = Some(PathBuf::from(value()?)),
            "--tls-port" => {
                tls.port = Some(
                    value()?
                        .parse()
                        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "--tls-port requires a number"))?,
                );
            }
            "--tls-cert" => tls.certificate = Some(PathBuf::from(value()?)),
            "--tls-key" => tls.private_key = Some(PathBuf::from(value()?)),
            "--tls-self-signed" => tls.self_signed = Some(PathBuf::from(value()?)),
            "--tls-san" => tls.extra_names.push(value()?),
            "--corpus-record" => corpus_output = Some(PathBuf::from(value()?)),
            "--corpus-src" => corpus_src = Some(value()?),
            "--server-domains" => server_domains.extend(
                value()?
                    .split(',')
                    .map(str::trim)
                    .filter(|domain| !domain.is_empty())
                    .map(str::to_owned),
            ),
            "--external" => external = Some(Upstream::parse(&value()?)?),
            "--register-only" => register_only = Some(register_only_names(&value()?)?),
            "--fixed-time" => fixed_time = Some(clock::parse_option(fixed_time, &value()?)?),
            "--accept-minio-client-checksum-omissions" => accept_minio_client_checksum_omissions = true,
            unknown => {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("unknown argument: {unknown}")));
            }
        }
    }
    if external.is_some() && !backend_flags_given.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "--external starts no backend, so {} would configure nothing the endpoint sees; \
                 configure the endpoint where it is started",
                backend_flags_given.join(", ")
            ),
        ));
    }
    let tls = tls.resolve(host)?;
    if let Some(listener) = tls.as_ref()
        && listener.port == port
        && port != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--tls-port must differ from --port; the plaintext listener stays up beside the encrypted one",
        ));
    }
    let corpus = match (corpus_output, corpus_src) {
        (None, None) => None,
        (Some(output), Some(src)) => Some(CorpusRecording { output, src }),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--corpus-record and --corpus-src must be given together",
            ));
        }
    };
    Ok(Options {
        data,
        address: SocketAddr::new(host, port),
        accounts: Accounts::build(primary, secondary, tenant)?,
        region,
        probe_log,
        lifecycle_debug_interval,
        tls,
        corpus,
        server_domains,
        external,
        register_only,
        fixed_time,
        accept_minio_client_checksum_omissions,
    })
}

/// The identity banner, one line per configured identity.
///
/// This is what an operator or a configuration generator reads to fill the `user_id` and
/// `display_name` of a suite configuration such as `ci/s3tests/s3tests.conf.tmpl`, which compares
/// both values verbatim. **No secret appears here**, and none ever may: this launcher's output is
/// captured to a file by `ci/lib/sut.sh` and attached to a CI run as an artifact.
fn identity_lines(accounts: &Accounts) -> Vec<String> {
    accounts
        .roles()
        .map(|(role, account)| {
            format!(
                "compat-sut identity {role} access-key {} owner-id {} display-name {}",
                account.access_key, account.owner_id, account.display_name
            )
        })
        .collect()
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw: Vec<String> = env::args().skip(1).collect();
    if raw.iter().any(|argument| argument == "--print-capabilities") {
        let directory = tempdir_for_capability_probe()?;
        let backend = FsBackend::open(&directory)?;
        for name in capability_names(&backend) {
            println!("{name}");
        }
        std::fs::remove_dir_all(&directory)?;
        return Ok(());
    }

    let options = parse_options(raw)?;
    // Before the assembly, whose start-up report is a set of `tracing` events.
    logging::install();
    let log = match options.probe_log.as_deref() {
        Some(path) => Some(Arc::new(ProbeLog::create(path)?)),
        None => None,
    };
    if let Some(upstream) = options.external.clone() {
        return observe(&options, upstream, log).await;
    }
    std::fs::create_dir_all(&options.data)?;
    let backend = Arc::new(service::open_backend(&options)?);
    let owners = Arc::new(BucketOwners::default());
    let service = build_service(&options, &backend, &owners)?;
    // Started only when a debug cadence was configured: at the production 24-hour interval the
    // sweeper would do nothing a suite could observe, and starting it anyway would make the flag
    // look load-bearing when it was not.
    let scheduler = match options.lifecycle_debug_interval {
        Some(_) => Some(backend.start_lifecycle_scheduler()?),
        None => None,
    };

    // Refused before any port is bound: a recorder that cannot start must stop the launcher, not
    // leave it serving unrecorded while a suite believes it is being recorded.
    let recorder = corpus::recorder(&options)?;
    // Both listeners serve this one value, so a request is authorized, served and recorded the same
    // way whichever socket it arrived on. The only difference is the transport fact, and that is
    // read from the socket by `DeclareTransport`, never from the request. The corpus recorder, when
    // there is one, is outermost, so it records the request as the client sent it.
    let served = tower::ServiceBuilder::new()
        .option_layer(recorder.clone())
        .service(DeclareTransport::new(ProbeService::new(service, log.clone())));
    let listeners = Listeners::bind(&options, served)?;
    println!("compat-sut region {}", options.region);
    for line in identity_lines(&options.accounts) {
        println!("{line}");
    }
    if let Some(interval) = options.lifecycle_debug_interval {
        println!("compat-sut lifecycle debug interval {}s", interval.as_secs());
    }

    tokio::signal::ctrl_c().await?;
    let (report, task) = listeners.shut_down().await?;
    if let Some(scheduler) = scheduler {
        let sweeps = scheduler.shutdown().await?;
        println!(
            "compat-sut lifecycle sweeps={} expired={} failed={}",
            sweeps.sweeps, sweeps.expired_objects, sweeps.failed_sweeps
        );
    }
    if let Some(log) = log.as_ref() {
        println!("compat-sut recorded {} probe record(s)", log.records());
    }
    if let Some(line) = corpus::report(recorder.as_ref()) {
        println!("{line}");
    }
    println!("compat-sut shutdown drained={} aborted={}", report.drained, report.aborted);
    task.await??;
    Ok(())
}

/// `--external`: no backend, the same listeners and probe, every request forwarded to `upstream`.
///
/// The last banner line names the endpoint; it is what a runner waits for, and it carries no
/// credential because the observer holds none.
async fn observe(options: &Options, upstream: Upstream, log: Option<Arc<ProbeLog>>) -> Result<(), Box<dyn std::error::Error>> {
    let authority = upstream.authority().to_owned();
    let served = DeclareTransport::new(ProbeService::new(Forward::new(upstream), log.clone()));
    let listeners = Listeners::bind(options, served)?;
    println!("compat-sut forwarding to http://{authority}");
    tokio::signal::ctrl_c().await?;
    let (report, task) = listeners.shut_down().await?;
    if let Some(log) = log.as_ref() {
        println!("compat-sut recorded {} probe record(s)", log.records());
    }
    println!("compat-sut shutdown drained={} aborted={}", report.drained, report.aborted);
    task.await??;
    Ok(())
}

/// The plaintext listener and, when configured, the encrypted one, serving one service value.
struct Listeners {
    plaintext: RunningServer,
    encrypted: Option<RunningServer>,
}

impl Listeners {
    /// Binds both listeners and prints the banner lines that name them.
    ///
    /// The encrypted listener is bound first. The plaintext port is what `ci/lib/sut.sh` polls for
    /// readiness, so once it answers, the TLS port is bound too and a generated authority is
    /// already on disk for the runner to hand out. The banner names the ports that were actually
    /// bound, so `--port 0` and `--tls-port 0` are usable for a local run.
    fn bind<S, B>(options: &Options, served: S) -> Result<Self, Box<dyn std::error::Error>>
    where
        S: tower::Service<http::Request<hyper::body::Incoming>, Response = http::Response<B>> + Clone + Send + 'static,
        S::Future: Send + 'static,
        S::Error: Into<Box<dyn std::error::Error + Send + Sync>> + Send + Sync + 'static,
        B: http_body::Body<Data = bytes::Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let encrypted = match options.tls.as_ref() {
            Some(listener) => {
                let handle = TlsHandle::new(listener.source.load()?)?;
                let config = ServerConfig {
                    bind_addr: SocketAddr::new(options.address.ip(), listener.port),
                    ..ServerConfig::default()
                };
                Some(Server::new(config, served.clone()).with_tls(handle).serve()?)
            }
            None => None,
        };
        let config = ServerConfig {
            bind_addr: options.address,
            plaintext: true,
            ..ServerConfig::default()
        };
        let plaintext = Server::new(config, served).serve()?;
        println!("compat-sut listening on http://{}", plaintext.local_addr);
        if let Some(encrypted) = encrypted.as_ref() {
            println!("compat-sut listening on https://{}", encrypted.local_addr);
        }
        if let Some(TlsSource::SelfSigned { authority_out, .. }) = options.tls.as_ref().map(|listener| &listener.source) {
            println!("compat-sut tls authority {}", authority_out.display());
        }
        Ok(Self { plaintext, encrypted })
    }

    /// Drains the encrypted listener, then triggers the plaintext one's shutdown and hands back its
    /// report and task for the caller to finish after its own teardown.
    async fn shut_down(self) -> Result<(ShutdownReport, PlaintextTask), Box<dyn std::error::Error>> {
        if let Some(encrypted) = self.encrypted {
            let report = encrypted.shutdown.trigger(Duration::from_secs(30)).await;
            println!("compat-sut tls shutdown drained={} aborted={}", report.drained, report.aborted);
            encrypted.task.await??;
        }
        let report = self.plaintext.shutdown.trigger(Duration::from_secs(30)).await;
        Ok((report, self.plaintext.task))
    }
}

/// The plaintext listener's task, awaited last so its error is the one that ends the process.
type PlaintextTask = tokio::task::JoinHandle<Result<(), rustfs_gateway_server::ServerError>>;

/// A throwaway directory for `--print-capabilities`, which must not disturb a real data root.
fn tempdir_for_capability_probe() -> io::Result<PathBuf> {
    let directory = env::temp_dir().join(format!("compat-sut-capabilities-{}", std::process::id()));
    std::fs::create_dir_all(&directory)?;
    Ok(directory)
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]
mod tests;
