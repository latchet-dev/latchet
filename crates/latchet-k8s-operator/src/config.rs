//! Operator configuration, Service annotations, and desired proxy plan parsing.

use std::collections::BTreeMap;
use std::net::IpAddr;

use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::naming;
use latchet_proto::policy::Proto;
use ring::digest::{digest, SHA256};
use serde_json::Value;

/// LoadBalancer class handled by this operator.
pub const LOAD_BALANCER_CLASS: &str = "latchet.dev/lb";
/// Finalizer added to managed Services so proxy pods log out before deletion finishes.
pub const FINALIZER: &str = "latchet.dev/finalizer";

/// Annotation enabling cluster Service publishing into the private network.
pub const ANN_EXPOSE: &str = "latchet.dev/expose";
/// Annotation configuring cluster-to-private-node egress forwarding (`<node>:<port>` or `<node>`).
pub const ANN_TARGET: &str = "latchet.dev/target";
/// Optional annotation overriding the default `<service>-<namespace>` node name.
pub const ANN_NODE_NAME: &str = "latchet.dev/node-name";
/// Optional annotation enabling PROXY protocol v2 on exposed TCP ports.
pub const ANN_PROXY_PROTOCOL: &str = "latchet.dev/proxy-protocol";
/// Optional comma-separated `key=value` pod label selector for egress NetworkPolicy.
pub const ANN_ALLOW_FROM: &str = "latchet.dev/allow-from";
/// Optional comma-separated tags (honored only with a scoped cloud token provider).
pub const ANN_TAGS: &str = "latchet.dev/tags";
/// Optional replica count annotation (values above 1 are rejected until multi-replica spec lands).
pub const ANN_REPLICAS: &str = "latchet.dev/replicas";

/// Label marking all resources created and owned by this operator.
pub const LABEL_MANAGED_BY: &str = "app.kubernetes.io/managed-by";
/// Value of [`LABEL_MANAGED_BY`].
pub const MANAGED_BY_VALUE: &str = "latchet-operator";
/// Label identifying one proxy group inside the proxy namespace.
pub const LABEL_PROXY: &str = "latchet.dev/proxy";
/// Label recording the owner Service's namespace.
pub const LABEL_SVC_NAMESPACE: &str = "latchet.dev/service-namespace";
/// Label recording the owner Service's name.
pub const LABEL_SVC_NAME: &str = "latchet.dev/service-name";
/// Label recording the owner Service's UID.
pub const LABEL_SVC_UID: &str = "latchet.dev/service-uid";
/// Label recording the proxy mode (`expose`, `loadbalancer`, or `egress`).
pub const LABEL_MODE: &str = "latchet.dev/mode";
/// Label recording the role of a managed object (`proxy`, `config`, `status`, `rbac`, `netpol`).
pub const LABEL_ROLE: &str = "latchet.dev/role";

/// Default container image for proxy pods.
pub fn default_proxy_image() -> String {
    format!("{}:{}", naming::CONTAINER_IMAGE, naming::PRODUCT_VERSION)
}

/// Runtime settings for the operator process.
#[derive(Debug, Clone)]
pub struct OperatorConfig {
    /// Human-readable cluster name reported in proxy node hostnames.
    pub cluster_name: String,
    /// Namespace where the operator creates isolated proxy Deployments and ConfigMaps.
    pub proxy_namespace: String,
    /// Optional single namespace to watch (`None` watches Services cluster-wide).
    pub watch_namespace: Option<String>,
    /// Container image run inside each managed proxy Deployment.
    pub proxy_image: String,
    /// Image pull policy for proxy pods (`IfNotPresent`, `Always`, `Never`).
    pub proxy_image_pull_policy: String,
    /// CPU request for proxy containers (e.g. `25m`).
    pub proxy_cpu_request: String,
    /// Memory request for proxy containers (e.g. `32Mi`).
    pub proxy_memory_request: String,
    /// Memory limit for proxy containers (e.g. `256Mi`).
    pub proxy_memory_limit: String,
    /// Periodic full reconciliation interval in seconds.
    pub resync_seconds: u64,
    /// Whether to write `NetworkPolicy` resources (enabled by default).
    pub manage_network_policies: bool,
}

impl OperatorConfig {
    /// Validates static configuration before contacting Kubernetes.
    pub fn validate(&self) -> Result<(), String> {
        if self.cluster_name.is_empty()
            || self.cluster_name.len() > 63
            || !self
                .cluster_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(format!(
                "cluster name `{}` must be 1..=63 ASCII letters, digits, '-', '_', or '.'",
                self.cluster_name
            ));
        }
        validate_k8s_label_name(&self.proxy_namespace, "proxy namespace")?;
        if let Some(ns) = &self.watch_namespace {
            validate_k8s_label_name(ns, "watch namespace")?;
        }
        if self.proxy_image.trim().is_empty() {
            return Err("proxy image must not be empty".to_owned());
        }
        if !matches!(
            self.proxy_image_pull_policy.as_str(),
            "Always" | "IfNotPresent" | "Never"
        ) {
            return Err(format!(
                "invalid image pull policy `{}` (expected Always, IfNotPresent, or Never)",
                self.proxy_image_pull_policy
            ));
        }
        Ok(())
    }

    /// Requires an explicit non-default cluster name in operator token mode when
    /// sidecars or Connectors are enabled so two clusters on one network do not
    /// share or renew each other's keys.
    pub fn validate_workload_cluster_name(
        &self,
        cloud_mode: bool,
        connectors_enabled: bool,
        inject_enabled: bool,
    ) -> Result<(), String> {
        if cloud_mode && (connectors_enabled || inject_enabled) && self.cluster_name == "default" {
            return Err(
                "set an explicit --cluster-name (other than \"default\") in operator token mode when Connectors or sidecar injection are enabled, so two clusters on one network do not renew each other's keys".to_owned(),
            );
        }
        Ok(())
    }
}

/// Which workflow a managed Kubernetes Service uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyMode {
    /// `latchet.dev/expose: "true"` publishing a cluster Service to the private network.
    Expose,
    /// `type: LoadBalancer` + `loadBalancerClass: latchet.dev/lb` with status writeback.
    LoadBalancer,
    /// `latchet.dev/target: "<node>:<port>"` giving cluster pods access to a private node.
    Egress,
}

impl ProxyMode {
    /// Stable lowercase mode name used in Kubernetes labels and logs.
    pub const fn as_str(self) -> &'static str {
        match self {
            ProxyMode::Expose => "expose",
            ProxyMode::LoadBalancer => "loadbalancer",
            ProxyMode::Egress => "egress",
        }
    }
}

/// One port mapping handled by a proxy pod.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePortPlan {
    /// Optional port name from the Service spec (used in Endpoints).
    pub name: String,
    /// Transport protocol.
    pub proto: Proto,
    /// Port exposed on the Kubernetes Service (or overlay port in expose/LB mode).
    pub service_port: u16,
    /// Unprivileged port the egress proxy pod binds on its pod IP.
    pub proxy_listen_port: u16,
    /// Destination port on the remote private node (egress mode) or Service port (expose mode).
    pub target_port: u16,
}

/// Fully validated reconciliation plan for one managed Kubernetes Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicePlan {
    /// Number of independent proxy identities.
    pub replicas: u8,
    /// Shared DNS label when running more than one proxy.
    pub service_group: Option<NodeName>,
    /// Service namespace.
    pub namespace: String,
    /// Service name.
    pub name: String,
    /// Service UID.
    pub uid: String,
    /// Deterministic Kubernetes resource prefix (`<= 63` RFC 1123 chars) in `proxy_namespace`.
    pub proxy_name: String,
    /// Requested Latchet node name in the private network.
    pub node_name: NodeName,
    /// Informational hostname reported during registration (`k8s-svc:<cluster>/<ns>/<svc>`).
    pub registration_hostname: String,
    /// Operating mode.
    pub mode: ProxyMode,
    /// Service ClusterIP (when concrete, needed for UDP expose targets).
    pub cluster_ip: Option<IpAddr>,
    /// Enable PROXY protocol v2 on TCP expose ports.
    pub proxy_protocol: bool,
    /// Remote private network target node name (egress mode only).
    pub egress_target_node: Option<String>,
    /// Optional pod label selector restricting egress sources inside `namespace`.
    pub allow_from_labels: BTreeMap<String, String>,
    /// Optional tags requested via `latchet.dev/tags` (enforced only by scoped cloud tokens).
    pub requested_tags: Vec<Tag>,
    /// Ports to publish or forward.
    pub ports: Vec<ServicePortPlan>,
}

/// Minimal view of a Kubernetes `v1/Service` extracted from API JSON.
#[derive(Debug, Clone)]
pub struct K8sService {
    /// `metadata.namespace`.
    pub namespace: String,
    /// `metadata.name`.
    pub name: String,
    /// `metadata.uid`.
    pub uid: String,
    /// `metadata.resourceVersion` for optimistic concurrency on finalizer patches.
    pub resource_version: Option<String>,
    /// `metadata.deletionTimestamp` is present.
    pub deleting: bool,
    /// `metadata.finalizers`.
    pub finalizers: Vec<String>,
    /// `metadata.annotations`.
    pub annotations: BTreeMap<String, String>,
    /// `spec.type` (defaults to `ClusterIP`).
    pub service_type: String,
    /// `spec.loadBalancerClass`.
    pub load_balancer_class: Option<String>,
    /// `spec.clusterIP`.
    pub cluster_ip: Option<String>,
    /// `spec.selector`.
    pub selector: BTreeMap<String, String>,
    /// `spec.ports`.
    pub ports: Vec<K8sServicePort>,
    /// Existing `status.loadBalancer.ingress` entries.
    pub lb_ingress: Vec<(Option<String>, Option<String>)>,
}

/// One entry in `Service.spec.ports`.
#[derive(Debug, Clone)]
pub struct K8sServicePort {
    /// Port name (may be empty for single-port Services).
    pub name: String,
    /// `TCP` or `UDP` (Kubernetes defaults to `TCP`).
    pub protocol: String,
    /// Service port number.
    pub port: u16,
    /// Explicit numeric `targetPort`, if set as an integer.
    pub target_port: Option<u16>,
    /// `targetPort` is the name of a container port.
    pub target_port_named: bool,
}

/// Result of classifying a Kubernetes `Service`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceDisposition {
    /// Not managed by Latchet (and carries no Latchet finalizer).
    Ignored,
    /// Service is being deleted or no longer opts into Latchet; tear down its proxy.
    Cleanup {
        /// Deterministic proxy resource prefix to remove.
        proxy_name: String,
        /// True when the Service still carries `FINALIZER`.
        has_finalizer: bool,
        /// True when `status.loadBalancer` should be cleared (Service still alive and not deleting).
        clear_lb_status: bool,
        /// Why a Service that asks to be published must not run a proxy.
        refused: Option<String>,
    },
    /// Service opted into Latchet, but its annotations or spec are invalid.
    Invalid {
        /// Human-readable error explaining what to fix.
        reason: String,
    },
    /// Service is managed and valid.
    Manage(Box<ServicePlan>),
}

impl K8sService {
    /// Parses a Kubernetes `v1/Service` JSON object.
    pub fn from_json(value: &Value) -> Result<Self, String> {
        let meta = value
            .get("metadata")
            .and_then(Value::as_object)
            .ok_or_else(|| "Service JSON missing metadata".to_owned())?;
        let namespace = meta
            .get("namespace")
            .and_then(Value::as_str)
            .ok_or_else(|| "Service metadata missing namespace".to_owned())?
            .to_owned();
        let name = meta
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| "Service metadata missing name".to_owned())?
            .to_owned();
        let uid = meta
            .get("uid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let resource_version = meta
            .get("resourceVersion")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let deleting = meta
            .get("deletionTimestamp")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty());
        let finalizers = meta
            .get("finalizers")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let annotations = meta
            .get("annotations")
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();

        let spec = value.get("spec").and_then(Value::as_object);
        let service_type = spec
            .and_then(|s| s.get("type"))
            .and_then(Value::as_str)
            .unwrap_or("ClusterIP")
            .to_owned();
        let load_balancer_class = spec
            .and_then(|s| s.get("loadBalancerClass"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let cluster_ip = spec
            .and_then(|s| s.get("clusterIP"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let selector = spec
            .and_then(|s| s.get("selector"))
            .and_then(Value::as_object)
            .map(|obj| {
                obj.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
                    .collect()
            })
            .unwrap_or_default();
        let ports = spec
            .and_then(|s| s.get("ports"))
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| {
                        let port_u64 = item.get("port")?.as_u64()?;
                        let port = u16::try_from(port_u64).ok()?;
                        if port == 0 {
                            return None;
                        }
                        let protocol = item
                            .get("protocol")
                            .and_then(Value::as_str)
                            .unwrap_or("TCP")
                            .to_ascii_uppercase();
                        let name = item
                            .get("name")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_owned();
                        let target_port = item
                            .get("targetPort")
                            .and_then(Value::as_u64)
                            .and_then(|v| u16::try_from(v).ok())
                            .filter(|&p| p > 0);
                        let target_port_named =
                            item.get("targetPort").is_some_and(Value::is_string);
                        Some(K8sServicePort {
                            target_port_named,
                            name,
                            protocol,
                            port,
                            target_port,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        let lb_ingress = value
            .pointer("/status/loadBalancer/ingress")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|entry| {
                        let ip = entry
                            .get("ip")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                        let host = entry
                            .get("hostname")
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned);
                        (host, ip)
                    })
                    .collect()
            })
            .unwrap_or_default();

        Ok(Self {
            namespace,
            name,
            uid,
            resource_version,
            deleting,
            finalizers,
            annotations,
            service_type,
            load_balancer_class,
            cluster_ip,
            selector,
            ports,
            lb_ingress,
        })
    }

    /// True when `FINALIZER` is present on this Service.
    pub fn has_finalizer(&self) -> bool {
        self.finalizers.iter().any(|f| f == FINALIZER)
    }

    /// Classifies this Service into ignored, cleanup, invalid, or a concrete proxy plan.
    pub fn classify(&self, cluster_name: &str) -> ServiceDisposition {
        let proxy_name = proxy_resource_name(&self.namespace, &self.name);
        let has_finalizer = self.has_finalizer();

        let is_lb = self.service_type == "LoadBalancer"
            && self.load_balancer_class.as_deref() == Some(LOAD_BALANCER_CLASS);
        let is_expose = self
            .annotations
            .get(ANN_EXPOSE)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));
        let raw_target = self
            .annotations
            .get(ANN_TARGET)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());

        let opted_in = is_lb || is_expose || raw_target.is_some();

        if self.deleting || !opted_in {
            if has_finalizer {
                return ServiceDisposition::Cleanup {
                    proxy_name,
                    has_finalizer: true,
                    clear_lb_status: !self.deleting
                        && !self.lb_ingress.is_empty()
                        && self.load_balancer_class.as_deref() == Some(LOAD_BALANCER_CLASS),
                    refused: None,
                };
            }
            return ServiceDisposition::Ignored;
        }

        // The proxy would connect to whatever name the Service points at, from
        // the operator's namespace and past the network policies that keep the
        // Service's author away from it. This comes before every other check
        // and takes a running proxy down: a proxy that is kept while the
        // Service is invalid would follow the name.
        if self.service_type == "ExternalName" && (is_lb || is_expose) {
            return ServiceDisposition::Cleanup {
                proxy_name,
                has_finalizer,
                clear_lb_status: false,
                refused: Some(format!(
                    "Service {}/{} has type ExternalName, which cannot be published. Publish the Service that selects the Pods.",
                    self.namespace, self.name
                )),
            };
        }

        // Validate mutually exclusive modes.
        if raw_target.is_some() && (is_lb || is_expose) {
            return ServiceDisposition::Invalid {
                reason: format!(
                    "Service {}/{} cannot combine `{ANN_TARGET}` with `{ANN_EXPOSE}` or `loadBalancerClass: {LOAD_BALANCER_CLASS}`.",
                    self.namespace, self.name
                ),
            };
        }

        let replicas = match self
            .annotations
            .get(ANN_REPLICAS)
            .map(String::as_str)
            .unwrap_or("1")
            .as_bytes()
        {
            [n @ b'1'..=b'8'] => n - b'0',
            _ => {
                return ServiceDisposition::Invalid {
                    reason: format!(
                        "Service {}/{} has invalid `{ANN_REPLICAS}` value `{}`. Set a number from 1 to 8.",
                        self.namespace,
                        self.name,
                        self.annotations.get(ANN_REPLICAS).map_or("", String::as_str)
                    ),
                }
            }
        };

        let mode = if raw_target.is_some() {
            ProxyMode::Egress
        } else if is_lb {
            ProxyMode::LoadBalancer
        } else {
            ProxyMode::Expose
        };

        let node_name = match self.annotations.get(ANN_NODE_NAME).map(|s| s.trim()) {
            Some(custom) if !custom.is_empty() => match NodeName::parse(custom) {
                Ok(parsed) => parsed,
                Err(_) => {
                    return ServiceDisposition::Invalid {
                        reason: format!(
                            "Service {}/{} has invalid `{ANN_NODE_NAME}` value `{custom}` (must be a lowercase DNS label 1..=63 chars).",
                            self.namespace, self.name
                        ),
                    };
                }
            },
            _ => default_node_name(&self.namespace, &self.name),
        };

        if self.annotations.contains_key(ANN_REPLICAS) && node_name.as_str().len() > 61 {
            return ServiceDisposition::Invalid {
                reason: format!(
                    "Service {}/{}: node name `{}` is too long with `{ANN_REPLICAS}`. Use at most 61 characters.",
                    self.namespace,
                    self.name,
                    node_name.as_str()
                ),
            };
        }
        let proxy_protocol = self
            .annotations
            .get(ANN_PROXY_PROTOCOL)
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"));

        let requested_tags = match parse_tags(self.annotations.get(ANN_TAGS).map(String::as_str)) {
            Ok(tags) => tags,
            Err(reason) => {
                return ServiceDisposition::Invalid {
                    reason: format!("Service {}/{}: {reason}", self.namespace, self.name),
                };
            }
        };

        if self.ports.is_empty() {
            return ServiceDisposition::Invalid {
                reason: format!(
                    "Service {}/{} declares no ports to publish or forward.",
                    self.namespace, self.name
                ),
            };
        }

        let cluster_ip = self
            .cluster_ip
            .as_deref()
            .filter(|ip| !ip.is_empty() && !ip.eq_ignore_ascii_case("none"))
            .and_then(|ip| ip.parse::<IpAddr>().ok());

        let registration_hostname =
            registration_hostname(cluster_name, &self.namespace, &self.name);
        let headless = self
            .cluster_ip
            .as_deref()
            .is_some_and(|ip| ip.eq_ignore_ascii_case("none"));

        match mode {
            ProxyMode::Expose | ProxyMode::LoadBalancer => {
                let mut ports = Vec::with_capacity(self.ports.len());
                for sp in &self.ports {
                    let proto = match sp.protocol.as_str() {
                        "TCP" => Proto::Tcp,
                        "UDP" => Proto::Udp,
                        other => {
                            return ServiceDisposition::Invalid {
                                reason: format!(
                                    "Service {}/{} uses unsupported protocol `{other}` (only TCP and UDP are supported).",
                                    self.namespace, self.name
                                ),
                            };
                        }
                    };
                    if proto == Proto::Udp && cluster_ip.is_none() {
                        return ServiceDisposition::Invalid {
                            reason: format!(
                                "Service {}/{} exposes UDP port {} without a concrete ClusterIP (headless UDP Services are not supported).",
                                self.namespace, self.name, sp.port
                            ),
                        };
                    }
                    // The name of a headless Service resolves to its Pods, so
                    // nothing maps the Service port to the one they listen on.
                    if headless && sp.target_port_named {
                        return ServiceDisposition::Invalid {
                            reason: format!(
                                "Service {}/{} is headless and port {} has a named targetPort. Use the port number.",
                                self.namespace, self.name, sp.port
                            ),
                        };
                    }
                    let target_port = match sp.target_port {
                        Some(target) if headless => target,
                        _ => sp.port,
                    };
                    ports.push(ServicePortPlan {
                        name: sp.name.clone(),
                        proto,
                        service_port: sp.port,
                        proxy_listen_port: sp.port,
                        target_port,
                    });
                }
                ServiceDisposition::Manage(Box::new(ServicePlan {
                    replicas,
                    service_group: self
                        .annotations
                        .contains_key(ANN_REPLICAS)
                        .then(|| node_name.clone()),
                    namespace: self.namespace.clone(),
                    name: self.name.clone(),
                    uid: self.uid.clone(),
                    proxy_name,
                    node_name,
                    registration_hostname,
                    mode,
                    cluster_ip,
                    proxy_protocol,
                    egress_target_node: None,
                    allow_from_labels: BTreeMap::new(),
                    requested_tags,
                    ports,
                }))
            }
            ProxyMode::Egress => {
                if !self.selector.is_empty() {
                    return ServiceDisposition::Invalid {
                        reason: format!(
                            "Egress Service {}/{} must omit `spec.selector` (found `{}`) so the operator can manage its Endpoints. Use `{ANN_ALLOW_FROM}` to restrict source pods.",
                            self.namespace,
                            self.name,
                            self.selector
                                .iter()
                                .map(|(k, v)| format!("{k}={v}"))
                                .collect::<Vec<_>>()
                                .join(",")
                        ),
                    };
                }
                if proxy_protocol {
                    return ServiceDisposition::Invalid {
                        reason: format!(
                            "Service {}/{}: `{ANN_PROXY_PROTOCOL}` applies only to exposed services, not `{ANN_TARGET}` egress.",
                            self.namespace, self.name
                        ),
                    };
                }
                let raw_target = raw_target.expect("egress mode requires target");
                let (target_node, explicit_port) = match parse_egress_target(raw_target) {
                    Ok(parsed) => parsed,
                    Err(reason) => {
                        return ServiceDisposition::Invalid {
                            reason: format!(
                                "Service {}/{} has invalid `{ANN_TARGET}`: {reason}",
                                self.namespace, self.name
                            ),
                        };
                    }
                };
                if explicit_port.is_some() && self.ports.len() > 1 {
                    return ServiceDisposition::Invalid {
                        reason: format!(
                            "Service {}/{} has {} ports with single-port `{ANN_TARGET}={raw_target}`; omit `:PORT` in `{ANN_TARGET}` to forward each Service port 1:1.",
                            self.namespace,
                            self.name,
                            self.ports.len()
                        ),
                    };
                }
                let allow_from_labels = match parse_label_selector(
                    self.annotations.get(ANN_ALLOW_FROM).map(String::as_str),
                ) {
                    Ok(labels) => labels,
                    Err(reason) => {
                        return ServiceDisposition::Invalid {
                            reason: format!(
                                "Service {}/{} has invalid `{ANN_ALLOW_FROM}`: {reason}",
                                self.namespace, self.name
                            ),
                        };
                    }
                };
                let mut ports = Vec::with_capacity(self.ports.len());
                let mut used_listen_ports = std::collections::BTreeSet::new();
                for (index, sp) in self.ports.iter().enumerate() {
                    let proto = match sp.protocol.as_str() {
                        "TCP" => Proto::Tcp,
                        "UDP" => Proto::Udp,
                        other => {
                            return ServiceDisposition::Invalid {
                                reason: format!(
                                    "Service {}/{} uses unsupported protocol `{other}`.",
                                    self.namespace, self.name
                                ),
                            };
                        }
                    };
                    let remote_port = explicit_port.unwrap_or(sp.port);
                    let listen_port = pick_unprivileged_port(
                        sp.target_port.unwrap_or(sp.port),
                        index,
                        &mut used_listen_ports,
                    );
                    ports.push(ServicePortPlan {
                        name: sp.name.clone(),
                        proto,
                        service_port: sp.port,
                        proxy_listen_port: listen_port,
                        target_port: remote_port,
                    });
                }
                ServiceDisposition::Manage(Box::new(ServicePlan {
                    replicas,
                    service_group: self
                        .annotations
                        .contains_key(ANN_REPLICAS)
                        .then(|| node_name.clone()),
                    namespace: self.namespace.clone(),
                    name: self.name.clone(),
                    uid: self.uid.clone(),
                    proxy_name,
                    node_name,
                    registration_hostname,
                    mode,
                    cluster_ip,
                    proxy_protocol: false,
                    egress_target_node: Some(target_node),
                    allow_from_labels,
                    requested_tags,
                    ports,
                }))
            }
        }
    }
}

/// Deterministic RFC 1123 resource name for one `(namespace, service)` pair (`<= 63` chars).
pub fn proxy_resource_name(namespace: &str, service: &str) -> String {
    let hash = short_hash(&format!("{namespace}/{service}"));
    let prefix = "latchet-svc-";
    // Reserve space for `-<8hex>` and suffixes like `-status` (7 chars) or `-netpol` (7 chars).
    let max_slug = 63 - prefix.len() - 1 - hash.len() - 7;
    let raw = format!("{service}-{namespace}");
    let slug = sanitize_label_prefix(&raw, max_slug);
    format!("{prefix}{slug}-{hash}")
}

/// Default Latchet node name `<service>-<namespace>`, truncated with a hash if longer than 63 chars.
pub fn default_node_name(namespace: &str, service: &str) -> NodeName {
    let raw = format!("{service}-{namespace}");
    if let Ok(name) = NodeName::parse(&raw) {
        return name;
    }
    let hash = short_hash(&format!("{namespace}/{service}"));
    let slug = sanitize_label_prefix(&raw, 63 - 1 - hash.len());
    let candidate = format!("{slug}-{hash}");
    NodeName::parse(&candidate).expect("sanitized fallback node name is always valid")
}

/// Informational registration hostname `k8s-svc:<cluster>/<namespace>/<service>` (<= 253 ASCII).
pub fn registration_hostname(cluster: &str, namespace: &str, service: &str) -> String {
    let full = format!("k8s-svc:{cluster}/{namespace}/{service}");
    if full.len() <= 253 {
        full
    } else {
        full[..253].to_owned()
    }
}

fn short_hash(input: &str) -> String {
    let d = digest(&SHA256, input.as_bytes());
    hex::encode(&d.as_ref()[..4])
}

fn sanitize_label_prefix(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    let mut prev_dash = false;
    for byte in raw.bytes() {
        let b = byte.to_ascii_lowercase();
        let ch = if b.is_ascii_lowercase() || b.is_ascii_digit() {
            prev_dash = false;
            b as char
        } else if !prev_dash {
            prev_dash = true;
            '-'
        } else {
            continue;
        };
        if out.len() >= max_len {
            break;
        }
        out.push(ch);
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "svc".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn pick_unprivileged_port(
    preferred: u16,
    index: usize,
    used: &mut std::collections::BTreeSet<u16>,
) -> u16 {
    let candidate = if preferred >= 1024 {
        preferred
    } else {
        10000u16.saturating_add(preferred)
    };
    if used.insert(candidate) {
        return candidate;
    }
    let mut fallback = 20000u16.saturating_add(index as u16);
    while !used.insert(fallback) {
        fallback = fallback.saturating_add(1);
    }
    fallback
}

/// Validates an egress target (`<node>:<port>` or `<node>`), forbidding whitespace and control chars.
fn parse_egress_target(raw: &str) -> Result<(String, Option<u16>), String> {
    if raw.is_empty() || raw.len() > 260 {
        return Err("target must be 1..=260 characters".to_owned());
    }
    if raw
        .bytes()
        .any(|b| !matches!(b, 0x21..=0x7e) || b == b';' || b == b'"' || b == b'\'')
    {
        return Err("target must contain only printable non-whitespace characters".to_owned());
    }
    let (host, port) = match raw.rsplit_once(':') {
        Some((h, p)) => {
            let parsed_port = p
                .parse::<u16>()
                .ok()
                .filter(|&v| v > 0)
                .ok_or_else(|| format!("invalid port `{p}` in target `{raw}`"))?;
            (h, Some(parsed_port))
        }
        None => (raw, None),
    };
    validate_target_node(host)?;
    Ok((host.to_ascii_lowercase(), port))
}

fn validate_target_node(host: &str) -> Result<(), String> {
    if host.is_empty() || host.len() > 253 {
        return Err("target node name must be 1..=253 characters".to_owned());
    }
    let lowered = host.to_ascii_lowercase();
    // Accept a 64-hex NodeId, a single NodeName label, or a dot-separated DNS name.
    if NodeId::from_hex(&lowered).is_ok() {
        return Ok(());
    }
    let trimmed = lowered.trim_end_matches('.');
    if trimmed.is_empty() {
        return Err("target node name must not be empty".to_owned());
    }
    for label in trimmed.split('.') {
        if NodeName::parse(label).is_err() {
            return Err(format!("`{host}` is not a valid private node or DNS name"));
        }
    }
    Ok(())
}

fn parse_tags(raw: Option<&str>) -> Result<Vec<Tag>, String> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    let mut tags = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let tag =
            Tag::parse(trimmed).map_err(|_| format!("invalid tag `{trimmed}` in `{ANN_TAGS}`"))?;
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    if tags.len() > 16 {
        return Err(format!("`{ANN_TAGS}` may list at most 16 tags"));
    }
    Ok(tags)
}

fn parse_label_selector(raw: Option<&str>) -> Result<BTreeMap<String, String>, String> {
    let Some(raw) = raw else {
        return Ok(BTreeMap::new());
    };
    let mut map = BTreeMap::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(format!("selector `{trimmed}` must use `key=value` format"));
        };
        let k = k.trim();
        let v = v.trim();
        validate_k8s_label_key(k)?;
        validate_k8s_label_value(v)?;
        map.insert(k.to_owned(), v.to_owned());
    }
    Ok(map)
}

pub(crate) fn validate_k8s_label_name(value: &str, what: &str) -> Result<(), String> {
    let ok = !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && value
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && value
            .as_bytes()
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if !ok {
        return Err(format!(
            "`{value}` is not a valid Kubernetes {what} (RFC 1123 label)"
        ));
    }
    Ok(())
}

fn validate_k8s_label_key(key: &str) -> Result<(), String> {
    if key.is_empty() || key.len() > 253 + 1 + 63 {
        return Err(format!("invalid label key `{key}`"));
    }
    let (prefix, name) = match key.split_once('/') {
        Some((p, n)) => (Some(p), n),
        None => (None, key),
    };
    if let Some(p) = prefix {
        if p.is_empty()
            || p.len() > 253
            || !p
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
            || p.contains("..")
            || p.starts_with('.')
            || p.ends_with('.')
        {
            return Err(format!("invalid label key prefix `{p}`"));
        }
    }
    validate_k8s_label_segment(name, "label key name")
}

fn validate_k8s_label_value(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    validate_k8s_label_segment(value, "label value")
}

fn validate_k8s_label_segment(seg: &str, what: &str) -> Result<(), String> {
    let ok = !seg.is_empty()
        && seg.len() <= 63
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && seg
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && seg.as_bytes().last().is_some_and(u8::is_ascii_alphanumeric);
    if !ok {
        return Err(format!("invalid Kubernetes {what} `{seg}`"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fuzz_replica_annotation() {
        let mut svc=K8sService::from_json(&json!({"metadata":{"namespace":"default","name":"web","uid":"abc","annotations":{"latchet.dev/expose":"true"}},"spec":{"ports":[{"port":80}]}})).unwrap();
        for byte in 0..=255u8 {
            for len in [0, 1, 2, 64, 4096] {
                let value = char::from(byte).to_string().repeat(len);
                svc.annotations.insert(ANN_REPLICAS.into(), value.clone());
                match svc.classify("test") {
                    ServiceDisposition::Manage(p) => {
                        assert!((1..=8).contains(&p.replicas));
                        assert_eq!(p.replicas.to_string(), value);
                    }
                    _ => assert!(!(len == 1 && (b'1'..=b'8').contains(&byte))),
                }
            }
        }
    }

    #[test]
    fn classifies_expose_loadbalancer_and_egress_services() {
        let expose = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "shop",
                "name": "web",
                "uid": "uid-1",
                "annotations": { "latchet.dev/expose": "true" }
            },
            "spec": {
                "type": "ClusterIP",
                "clusterIP": "10.43.0.10",
                "ports": [{"name": "http", "port": 80, "protocol": "TCP"}]
            }
        }))
        .unwrap();
        let ServiceDisposition::Manage(plan) = expose.classify("prod") else {
            panic!("expected manage");
        };
        assert_eq!(plan.mode, ProxyMode::Expose);
        assert_eq!(plan.node_name.as_str(), "web-shop");
        assert_eq!(plan.registration_hostname, "k8s-svc:prod/shop/web");
        assert_eq!(plan.ports.len(), 1);
        assert_eq!(plan.ports[0].service_port, 80);

        let lb = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "shop",
                "name": "api",
                "uid": "uid-2",
                "annotations": { "latchet.dev/node-name": "shop-api" }
            },
            "spec": {
                "type": "LoadBalancer",
                "loadBalancerClass": "latchet.dev/lb",
                "clusterIP": "10.43.0.11",
                "ports": [{"port": 8443, "protocol": "TCP"}]
            }
        }))
        .unwrap();
        let ServiceDisposition::Manage(lb_plan) = lb.classify("prod") else {
            panic!("expected manage lb");
        };
        assert_eq!(lb_plan.mode, ProxyMode::LoadBalancer);
        assert_eq!(lb_plan.node_name.as_str(), "shop-api");

        let egress = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "app",
                "name": "private-db",
                "uid": "uid-3",
                "annotations": {
                    "latchet.dev/target": "db:5432",
                    "latchet.dev/allow-from": "app=backend,tier=api"
                }
            },
            "spec": {
                "type": "ClusterIP",
                "ports": [{"name": "pg", "port": 80, "protocol": "TCP"}]
            }
        }))
        .unwrap();
        let ServiceDisposition::Manage(egress_plan) = egress.classify("prod") else {
            panic!("expected manage egress");
        };
        assert_eq!(egress_plan.mode, ProxyMode::Egress);
        assert_eq!(egress_plan.egress_target_node.as_deref(), Some("db"));
        assert_eq!(egress_plan.ports[0].service_port, 80);
        // Port 80 is remapped to an unprivileged listen port for uid 10001.
        assert_eq!(egress_plan.ports[0].proxy_listen_port, 10080);
        assert_eq!(egress_plan.ports[0].target_port, 5432);
        assert_eq!(
            egress_plan.allow_from_labels.get("app").map(String::as_str),
            Some("backend")
        );
    }

    #[test]
    fn rejects_invalid_combinations_and_other_load_balancer_classes() {
        let other_lb = K8sService::from_json(&json!({
            "metadata": {"namespace": "default", "name": "aws-lb", "uid": "u1"},
            "spec": {
                "type": "LoadBalancer",
                "loadBalancerClass": "service.k8s.aws/nlb",
                "ports": [{"port": 80}]
            }
        }))
        .unwrap();
        assert_eq!(other_lb.classify("c"), ServiceDisposition::Ignored);

        let conflict = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "default",
                "name": "bad",
                "uid": "u2",
                "annotations": {
                    "latchet.dev/expose": "true",
                    "latchet.dev/target": "db:5432"
                }
            },
            "spec": {"ports": [{"port": 5432}]}
        }))
        .unwrap();
        assert!(matches!(
            conflict.classify("c"),
            ServiceDisposition::Invalid { .. }
        ));

        let external = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "default",
                "name": "elsewhere",
                "uid": "u4",
                "annotations": {"latchet.dev/expose": "true"}
            },
            "spec": {
                "type": "ExternalName",
                "externalName": "db.other-team.svc.cluster.local",
                "ports": [{"port": 5432}]
            }
        }))
        .unwrap();
        assert!(matches!(
            external.classify("c"),
            ServiceDisposition::Cleanup {
                refused: Some(_),
                ..
            }
        ));

        let mut multi_rep = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "default",
                "name": "web",
                "uid": "u3",
                "annotations": {
                    "latchet.dev/expose": "true",
                    "latchet.dev/replicas": "3"
                }
            },
            "spec": {"ports": [{"port": 80}]}
        }))
        .unwrap();
        assert!(matches!(
            multi_rep.classify("c"),
            ServiceDisposition::Manage(plan) if plan.replicas==3
        ));

        multi_rep
            .annotations
            .insert(ANN_REPLICAS.into(), "1".into());
        assert!(
            matches!(multi_rep.classify("c"),ServiceDisposition::Manage(plan) if plan.replicas==1 && plan.service_group.is_some())
        );
        for count in ["0", "9", "01", "-1", "99999999999999999999999999"] {
            multi_rep
                .annotations
                .insert(ANN_REPLICAS.into(), count.into());
            assert!(matches!(
                multi_rep.classify("c"),
                ServiceDisposition::Invalid { .. }
            ));
        }
        let egress_with_selector = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "default",
                "name": "db",
                "uid": "u4",
                "annotations": {"latchet.dev/target": "db:5432"}
            },
            "spec": {
                "selector": {"app": "wrong"},
                "ports": [{"port": 5432}]
            }
        }))
        .unwrap();
        assert!(matches!(
            egress_with_selector.classify("c"),
            ServiceDisposition::Invalid { .. }
        ));
    }

    #[test]
    fn long_service_names_stay_within_rfc1123_limits() {
        let long_ns = "a".repeat(50);
        let long_svc = "b".repeat(50);
        let proxy = proxy_resource_name(&long_ns, &long_svc);
        assert!(proxy.len() + 7 <= 63, "{proxy}");
        assert!(validate_k8s_label_name(&proxy, "proxy").is_ok());
        let node = default_node_name(&long_ns, &long_svc);
        assert!(node.as_str().len() <= 63);
    }

    #[test]
    fn egress_target_accepts_node_id_and_dns_names() {
        let hex_id = "ab".repeat(32);
        let (host, port) = parse_egress_target(&format!("{hex_id}:5432")).unwrap();
        assert_eq!(host, hex_id);
        assert_eq!(port, Some(5432));
        let (fqdn, port2) = parse_egress_target("db.latchet.internal:5432").unwrap();
        assert_eq!(fqdn, "db.latchet.internal");
        assert_eq!(port2, Some(5432));
    }

    #[test]
    fn token_mode_requires_explicit_cluster_name_for_sidecars_and_connectors() {
        let mut cfg = OperatorConfig {
            cluster_name: "default".into(),
            proxy_namespace: "latchet-system".into(),
            watch_namespace: None,
            proxy_image: "ghcr.io/latchet-dev/latchet:test".into(),
            proxy_image_pull_policy: "IfNotPresent".into(),
            proxy_cpu_request: "25m".into(),
            proxy_memory_request: "32Mi".into(),
            proxy_memory_limit: "256Mi".into(),
            resync_seconds: 30,
            manage_network_policies: true,
        };
        // Static mode or Service-only token mode still accepts "default".
        assert!(cfg
            .validate_workload_cluster_name(false, true, true)
            .is_ok());
        assert!(cfg
            .validate_workload_cluster_name(true, false, false)
            .is_ok());
        // Token mode with sidecars or Connectors rejects "default".
        assert!(cfg
            .validate_workload_cluster_name(true, true, false)
            .is_err());
        assert!(cfg
            .validate_workload_cluster_name(true, false, true)
            .is_err());
        // Explicit cluster name passes.
        cfg.cluster_name = "prod-eu".into();
        assert!(cfg.validate_workload_cluster_name(true, true, true).is_ok());
    }
}
