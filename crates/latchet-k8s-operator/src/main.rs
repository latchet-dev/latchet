#![forbid(unsafe_code)]
//! Entry point for `latchet-k8s-operator`.

use latchet_k8s_operator::{webhook, workloads};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};

use latchet_k8s_operator::config::{default_proxy_image, OperatorConfig};
use latchet_k8s_operator::credentials::{
    CredentialProvider, HostedCloudTokenProvider, SelfHostedDelegatedKeyConfig,
    SelfHostedDelegatedKeyProvider, StaticJoinKeyProvider,
};
use latchet_k8s_operator::k8s::K8sClient;
use latchet_k8s_operator::reconciler::Reconciler;
use latchet_k8s_operator::sys;
use latchet_proto::identity::Tag;

#[derive(Debug, Parser)]
#[command(
    name = "latchet-k8s-operator",
    version = latchet_proto::naming::PRODUCT_VERSION,
    about = "Kubernetes operator for Latchet Services, LoadBalancer, and egress proxies"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// Logical cluster name reported in proxy hostnames.
    #[arg(long, env = "LATCHET_CLUSTER_NAME", default_value = "default")]
    cluster_name: String,

    /// Namespace where isolated proxy Deployments and ConfigMaps are created.
    /// Defaults to the operator pod's own namespace.
    #[arg(long, env = "LATCHET_PROXY_NAMESPACE")]
    proxy_namespace: Option<String>,

    /// Optional single namespace to watch for Services (empty watches all namespaces).
    #[arg(long, env = "LATCHET_WATCH_NAMESPACE")]
    watch_namespace: Option<String>,

    /// Container image run inside each managed proxy Deployment.
    #[arg(long, env = "LATCHET_PROXY_IMAGE", default_value_t = default_proxy_image())]
    proxy_image: String,

    /// Image pull policy for managed proxy Deployments.
    #[arg(
        long,
        env = "LATCHET_PROXY_IMAGE_PULL_POLICY",
        default_value = "IfNotPresent"
    )]
    proxy_image_pull_policy: String,

    /// CPU request for proxy containers.
    #[arg(long, env = "LATCHET_PROXY_CPU_REQUEST", default_value = "25m")]
    proxy_cpu_request: String,

    /// Memory request for proxy containers.
    #[arg(long, env = "LATCHET_PROXY_MEMORY_REQUEST", default_value = "32Mi")]
    proxy_memory_request: String,

    /// Memory limit for proxy containers.
    #[arg(long, env = "LATCHET_PROXY_MEMORY_LIMIT", default_value = "256Mi")]
    proxy_memory_limit: String,

    /// Pre-created Secret in proxy_namespace holding a reusable ephemeral join key (self-hosted mode).
    #[arg(
        long,
        env = "LATCHET_JOIN_SECRET",
        default_value = "latchet-operator-join"
    )]
    join_secret: String,

    /// Key inside `join_secret` (or `delegated_join_secret`) holding the join token.
    #[arg(long, env = "LATCHET_JOIN_SECRET_KEY", default_value = "LATCHET_JOIN")]
    join_secret_key: String,

    /// Pre-created Secret in proxy_namespace holding a delegable parent join key (self-hosted delegated mode).
    #[arg(long, env = "LATCHET_DELEGATED_JOIN_SECRET")]
    delegated_join_secret: Option<String>,

    /// Dedicated Secret in proxy_namespace persisting the operator's Ed25519 parent identity keypair.
    #[arg(
        long,
        env = "LATCHET_DELEGATED_IDENTITY_SECRET",
        default_value = "latchet-operator-identity"
    )]
    delegated_identity_secret: String,

    /// Comma-separated default tags for Services without `latchet.dev/tags` in self-hosted delegated mode.
    #[arg(long, env = "LATCHET_DEFAULT_TAGS")]
    default_tags: Option<String>,

    /// Lifetime in seconds requested for each minted child join key in self-hosted delegated mode.
    #[arg(long, env = "LATCHET_CHILD_KEY_TTL", default_value_t = 3600)]
    child_key_ttl: u64,

    /// Maximum uses per minted child join key in self-hosted delegated mode (default 1).
    #[arg(long, env = "LATCHET_CHILD_KEY_MAX_USES", default_value_t = 1)]
    child_key_max_uses: u32,

    /// Optional hosted-cloud API base URL (`https://...`) for scoped-token key minting.
    #[arg(long, env = "LATCHET_CLOUD_API_URL")]
    cloud_api_url: Option<String>,

    /// Mounted file holding the hosted-cloud scoped operator token (used with --cloud-api-url).
    #[arg(long, env = "LATCHET_CLOUD_TOKEN_FILE")]
    cloud_token_file: Option<PathBuf>,

    /// Full reconciliation interval in seconds.
    #[arg(long, env = "LATCHET_RESYNC_SECONDS", default_value_t = 30)]
    resync_seconds: u64,

    /// Disable managing NetworkPolicy resources for proxy pods.
    #[arg(
        long,
        env = "LATCHET_DISABLE_NETWORK_POLICIES",
        default_value_t = false
    )]
    disable_network_policies: bool,

    /// Heartbeat file updated after each successful reconcile (used by shell-less probes).
    #[arg(
        long,
        env = "LATCHET_READY_FILE",
        default_value = "/var/run/latchet-operator/ready"
    )]
    ready_file: PathBuf,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Shell-less liveness/readiness probe checking the operator heartbeat file.
    Probe {
        /// Path to the heartbeat file written by the operator loop.
        #[arg(
            long,
            env = "LATCHET_READY_FILE",
            default_value = "/var/run/latchet-operator/ready"
        )]
        ready_file: PathBuf,
        /// Maximum acceptable heartbeat age in seconds.
        #[arg(long, default_value_t = 90)]
        max_age_secs: u64,
    },
}

fn run_probe(ready_file: &PathBuf, max_age_secs: u64) -> ExitCode {
    let raw = match std::fs::read_to_string(ready_file) {
        Ok(s) => s,
        Err(_) => return ExitCode::FAILURE,
    };
    let ts: u64 = match raw.trim().parse() {
        Ok(v) => v,
        Err(_) => return ExitCode::FAILURE,
    };
    let now = unix_now();
    if now.saturating_sub(ts) <= max_age_secs {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_ready_heartbeat(path: &PathBuf) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    let content = format!("{}\n", unix_now());
    if std::fs::write(&tmp, content).is_ok() {
        let _ = std::fs::rename(&tmp, path);
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Some(Command::Probe {
        ready_file,
        max_age_secs,
    }) = cli.command
    {
        return run_probe(&ready_file, max_age_secs);
    }

    {
        use tracing_subscriber::layer::SubscriberExt as _;
        use tracing_subscriber::util::SubscriberInitExt as _;
        let targets = std::env::var("RUST_LOG")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .and_then(|value| value.parse::<tracing_subscriber::filter::Targets>().ok())
            .unwrap_or_else(|| "info".parse().expect("valid default log filter"));
        let _ = tracing_subscriber::registry()
            .with(
                tracing_subscriber::fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_ansi(false)
                    .with_target(false),
            )
            .with(targets)
            .try_init();
    }

    if let Err(err) = run_operator(cli).await {
        error!(error = %err, "operator exited with error");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

async fn run_operator(cli: Cli) -> Result<(), String> {
    let proxy_namespace = match cli.proxy_namespace.filter(|s| !s.trim().is_empty()) {
        Some(ns) => ns,
        None => K8sClient::in_cluster_namespace()?,
    };
    let watch_namespace = cli
        .watch_namespace
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let cfg = OperatorConfig {
        cluster_name: cli.cluster_name,
        proxy_namespace,
        watch_namespace,
        proxy_image: cli.proxy_image,
        proxy_image_pull_policy: cli.proxy_image_pull_policy,
        proxy_cpu_request: cli.proxy_cpu_request,
        proxy_memory_request: cli.proxy_memory_request,
        proxy_memory_limit: cli.proxy_memory_limit,
        resync_seconds: cli.resync_seconds.max(5),
        manage_network_policies: !cli.disable_network_policies,
    };
    cfg.validate()?;

    let client = Arc::new(K8sClient::from_env()?);
    let delegated_join_secret = cli
        .delegated_join_secret
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let creds: Arc<dyn CredentialProvider> = match (
        cli.cloud_api_url,
        cli.cloud_token_file,
        delegated_join_secret,
    ) {
        (Some(_), _, Some(_)) | (_, Some(_), Some(_)) => {
            return Err(
                    "--delegated-join-secret cannot be combined with --cloud-api-url or --cloud-token-file"
                        .to_owned(),
                );
        }
        (Some(url), Some(token_file), None) => {
            Arc::new(HostedCloudTokenProvider::new(&url, token_file)?)
        }
        (Some(_), None, None) => {
            return Err("--cloud-api-url requires --cloud-token-file".to_owned());
        }
        (None, Some(_), None) => {
            return Err("--cloud-token-file requires --cloud-api-url".to_owned());
        }
        (None, None, Some(delegated_secret)) => {
            let default_tags = parse_default_tags(cli.default_tags.as_deref())?;
            let provider = SelfHostedDelegatedKeyProvider::init(
                client.as_ref(),
                SelfHostedDelegatedKeyConfig {
                    cluster_name: cfg.cluster_name.clone(),
                    proxy_namespace: cfg.proxy_namespace.clone(),
                    delegated_join_secret: delegated_secret,
                    delegated_join_secret_key: cli.join_secret_key.clone(),
                    identity_secret: cli.delegated_identity_secret,
                    default_tags,
                    child_key_ttl: cli.child_key_ttl,
                    child_key_max_uses: cli.child_key_max_uses,
                },
            )
            .await?;
            Arc::new(provider)
        }
        (None, None, None) => Arc::new(StaticJoinKeyProvider::new(
            cli.join_secret.clone(),
            cli.join_secret_key.clone(),
        )?),
    };

    if creds.kind() == "static-join-secret" {
        if std::env::var_os("LATCHET_CONNECTORS").is_some() {
            tokio::spawn(workloads::connectors(
                client.clone(),
                cfg.clone(),
                cli.join_secret,
                cli.join_secret_key,
            ));
        }
        if let Ok(namespace) = std::env::var("LATCHET_INJECT_NAMESPACE") {
            webhook::start(client.clone(), cfg.clone(), namespace)?;
        }
    }
    let reconciler = Arc::new(Reconciler::new(
        Arc::clone(&client),
        Arc::clone(&creds),
        cfg.clone(),
    ));

    info!(
        cluster = %cfg.cluster_name,
        proxy_namespace = %cfg.proxy_namespace,
        watch_namespace = cfg.watch_namespace.as_deref().unwrap_or("*"),
        credentials = creds.kind(),
        proxy_image = %cfg.proxy_image,
        "starting latchet-k8s-operator"
    );

    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        sys::shutdown().await;
        let _ = signal_tx.send(true);
    });

    let (wake_tx, mut wake_rx) = mpsc::channel::<()>(8);

    // Background Service watch pushes wake signals whenever any Service changes.
    let watch_client = Arc::clone(&client);
    let watch_base = reconciler.services_list_path();
    let watch_shutdown = shutdown_rx.clone();
    let watch_wake = wake_tx.clone();
    let watch_task = tokio::spawn(async move {
        loop {
            if *watch_shutdown.borrow() {
                break;
            }
            let path =
                format!("{watch_base}?watch=true&allowWatchBookmarks=true&timeoutSeconds=240");
            let res = watch_client
                .watch_lines(&path, watch_shutdown.clone(), |_| {
                    let _ = watch_wake.try_send(());
                })
                .await;
            if *watch_shutdown.borrow() {
                break;
            }
            if let Err(err) = res {
                warn!(error = %err, "Service watch stream ended; reconnecting");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            let _ = watch_wake.try_send(());
        }
    });

    // Watch status ConfigMaps in proxy_namespace so LoadBalancer status updates
    // are written back as soon as a proxy pod joins or restarts.
    let status_watch_client = Arc::clone(&client);
    let status_watch_ns = cfg.proxy_namespace.clone();
    let status_watch_shutdown = shutdown_rx.clone();
    let status_watch_wake = wake_tx.clone();
    let status_watch_task = tokio::spawn(async move {
        let selector = latchet_k8s_operator::k8s::encode_query_value(
            "app.kubernetes.io/managed-by=latchet-operator,latchet.dev/role=status",
        );
        let path = format!(
            "/api/v1/namespaces/{status_watch_ns}/configmaps?watch=true&allowWatchBookmarks=true&timeoutSeconds=240&labelSelector={selector}"
        );
        loop {
            if *status_watch_shutdown.borrow() {
                break;
            }
            let res = status_watch_client
                .watch_lines(&path, status_watch_shutdown.clone(), |_| {
                    let _ = status_watch_wake.try_send(());
                })
                .await;
            if *status_watch_shutdown.borrow() {
                break;
            }
            if let Err(err) = res {
                warn!(error = %err, "status ConfigMap watch stream ended; reconnecting");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            let _ = status_watch_wake.try_send(());
        }
    });

    let resync_interval = Duration::from_secs(cfg.resync_seconds);
    let fast_interval = Duration::from_secs(2);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        // Drain coalesced wakeups BEFORE reconciling so any watch event that
        // arrives while `reconcile_all` is running stays queued for the next turn.
        while wake_rx.try_recv().is_ok() {}

        let next_wait = match reconciler.reconcile_all().await {
            Ok(summary) => {
                write_ready_heartbeat(&cli.ready_file);
                let wait = if summary.needs_fast_requeue {
                    fast_interval
                } else {
                    resync_interval
                };
                summary.renew_at.map_or(wait, |deadline| {
                    wait.min(
                        deadline
                            .duration_since(std::time::SystemTime::now())
                            .unwrap_or_default(),
                    )
                })
            }
            Err(err) => {
                warn!(error = %err, "reconciliation pass failed; retrying");
                Duration::from_secs(3)
            }
        };

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = wake_rx.recv() => {
                // Brief debounce so bursts of events reconcile together.
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            _ = tokio::time::sleep(next_wait) => {}
        }
    }

    let _ = shutdown_tx.send(true);
    watch_task.abort();
    status_watch_task.abort();
    info!("latchet-k8s-operator stopped");
    Ok(())
}

fn parse_default_tags(raw: Option<&str>) -> Result<Vec<Tag>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut tags = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tag = Tag::parse(trimmed)
            .map_err(|e| format!("invalid tag `{trimmed}` in --default-tags: {e}"))?;
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    Ok(tags)
}
