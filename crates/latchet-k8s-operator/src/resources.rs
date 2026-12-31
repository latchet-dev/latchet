//! Pure Kubernetes resource builders for operator-managed Latchet proxies.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use latchet_proto::policy::Proto;
use serde_json::{json, Map, Value};

use crate::config::{
    OperatorConfig, ProxyMode, ServicePlan, LABEL_MANAGED_BY, LABEL_MODE, LABEL_PROXY, LABEL_ROLE,
    LABEL_SVC_NAME, LABEL_SVC_NAMESPACE, LABEL_SVC_UID, MANAGED_BY_VALUE,
};

/// Resource names derived deterministically for one proxy instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyResourceNames {
    /// Deployment and ServiceAccount name.
    pub deployment: String,
    /// Declarative `node.conf` ConfigMap name.
    pub config_map: String,
    /// Public status ConfigMap name (`fqdn`, `ip6`, `online`).
    pub status_map: String,
    /// Per-proxy minted join Secret name (used only in hosted-cloud minted-key mode).
    pub minted_join_secret: String,
    /// Per-proxy Role and RoleBinding name.
    pub rbac: String,
    /// Per-proxy NetworkPolicy name.
    pub netpol: String,
}

impl ProxyResourceNames {
    /// Derives every child object name inside `proxy_namespace` from `proxy_name`.
    pub fn for_proxy(proxy_name: &str) -> Self {
        Self {
            deployment: proxy_name.to_owned(),
            config_map: format!("{proxy_name}-cfg"),
            status_map: format!("{proxy_name}-status"),
            minted_join_secret: format!("{proxy_name}-join"),
            rbac: format!("{proxy_name}-rbac"),
            netpol: format!("{proxy_name}-netpol"),
        }
    }
}

/// Renders the declarative `node.conf` content for a proxy pod.
pub fn render_node_conf(plan: &ServicePlan) -> String {
    let mut lines = Vec::with_capacity(plan.ports.len() + 1);
    lines.push(format!(
        "# Managed by latchet-operator for Service {}/{} ({})",
        plan.namespace,
        plan.name,
        plan.mode.as_str()
    ));
    match plan.mode {
        ProxyMode::Expose | ProxyMode::LoadBalancer => {
            for port in &plan.ports {
                match port.proto {
                    Proto::Tcp => {
                        let target =
                            format!("{}.{}.svc:{}", plan.name, plan.namespace, port.service_port);
                        if plan.proxy_protocol {
                            lines.push(format!(
                                "expose {} --target {} --proxy-protocol",
                                port.service_port, target
                            ));
                        } else {
                            lines.push(format!("expose {} --target {}", port.service_port, target));
                        }
                    }
                    Proto::Udp => {
                        let ip = plan
                            .cluster_ip
                            .expect("validated UDP expose always has a concrete ClusterIP");
                        let target = match ip {
                            std::net::IpAddr::V4(v4) => format!("{v4}:{}", port.service_port),
                            std::net::IpAddr::V6(v6) => format!("[{v6}]:{}", port.service_port),
                        };
                        lines.push(format!(
                            "expose {} --udp --target {}",
                            port.service_port, target
                        ));
                    }
                }
            }
        }
        ProxyMode::Egress => {
            let target_node = plan
                .egress_target_node
                .as_deref()
                .expect("validated egress plan has target node");
            for port in &plan.ports {
                match port.proto {
                    Proto::Tcp => {
                        lines.push(format!(
                            "forward {} {}:{}",
                            port.proxy_listen_port, target_node, port.target_port
                        ));
                    }
                    Proto::Udp => {
                        lines.push(format!(
                            "forward {} {}:{} --udp",
                            port.proxy_listen_port, target_node, port.target_port
                        ));
                    }
                }
            }
        }
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

pub(crate) fn common_labels(plan: &ServicePlan, role: &str) -> Value {
    json!({
        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
        "app.kubernetes.io/name": "latchet-proxy",
        LABEL_PROXY: plan.proxy_name,
        LABEL_SVC_NAMESPACE: plan.namespace,
        LABEL_SVC_NAME: plan.name,
        LABEL_SVC_UID: plan.uid,
        LABEL_MODE: plan.mode.as_str(),
        LABEL_ROLE: role,
    })
}

/// Builds the dedicated per-Service `ServiceAccount`.
pub fn build_service_account(cfg: &OperatorConfig, plan: &ServicePlan) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    json!({
        "apiVersion": "v1",
        "kind": "ServiceAccount",
        "metadata": {
            "name": names.deployment,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "rbac"),
        },
        "automountServiceAccountToken": false,
    })
}

/// Builds the least-privilege `Role` allowing the proxy to patch ONLY its own status ConfigMap.
pub fn build_status_role(cfg: &OperatorConfig, plan: &ServicePlan) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "Role",
        "metadata": {
            "name": names.rbac,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "rbac"),
        },
        "rules": [
            {
                "apiGroups": [""],
                "resources": ["configmaps"],
                "resourceNames": [names.status_map],
                "verbs": ["get", "patch"],
            }
        ]
    })
}

/// Builds the `RoleBinding` attaching [`build_status_role`] to the proxy's `ServiceAccount`.
pub fn build_status_role_binding(cfg: &OperatorConfig, plan: &ServicePlan) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    json!({
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "RoleBinding",
        "metadata": {
            "name": names.rbac,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "rbac"),
        },
        "subjects": [
            {
                "kind": "ServiceAccount",
                "name": names.deployment,
                "namespace": cfg.proxy_namespace,
            }
        ],
        "roleRef": {
            "apiGroup": "rbac.authorization.k8s.io",
            "kind": "Role",
            "name": names.rbac,
        }
    })
}

/// Builds the declarative `node.conf` `ConfigMap`.
pub fn build_config_map(cfg: &OperatorConfig, plan: &ServicePlan) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": names.config_map,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "config"),
        },
        "data": {
            "node.conf": render_node_conf(plan),
        }
    })
}

/// Builds the empty pre-created status `ConfigMap` that the proxy pod patches with public status.
pub fn build_status_config_map(cfg: &OperatorConfig, plan: &ServicePlan) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": names.status_map,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "status"),
        },
        "data": {}
    })
}

/// Builds a per-proxy join Secret when using hosted-cloud minted keys.
pub fn build_minted_join_secret(
    cfg: &OperatorConfig,
    plan: &ServicePlan,
    token: &str,
    key_id: Option<&str>,
) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    let mut annotations = Map::new();
    if let Some(id) = key_id {
        annotations.insert(
            "latchet.dev/cloud-key-id".to_owned(),
            Value::String(id.to_owned()),
        );
    }
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "type": "Opaque",
        "metadata": {
            "name": names.minted_join_secret,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "join"),
            "annotations": annotations,
        },
        "data": {
            "LATCHET_JOIN": BASE64.encode(token.as_bytes()),
        }
    })
}

/// Builds the hardened single-Service proxy `Deployment`.
pub fn build_deployment(
    cfg: &OperatorConfig,
    plan: &ServicePlan,
    join_secret_name: &str,
    join_secret_key: &str,
) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    let args = vec![
        "up".to_owned(),
        "--ephemeral".to_owned(),
        "--state-dir".to_owned(),
        "/var/lib/latchet/node".to_owned(),
        "--join-file".to_owned(),
        format!("/etc/latchet-join/{join_secret_key}"),
        "--config".to_owned(),
        "/etc/latchet/node.conf".to_owned(),
        "--name".to_owned(),
        plan.node_name.as_str().to_owned(),
        "--hostname".to_owned(),
        plan.registration_hostname.clone(),
        "--status-configmap".to_owned(),
        names.status_map.clone(),
        "--status-configmap-namespace".to_owned(),
        cfg.proxy_namespace.clone(),
    ];

    let mut env = Vec::new();
    if plan.mode == ProxyMode::Egress {
        // Bind forwards explicitly to this pod's own IP (never 0.0.0.0) so kube-proxy
        // can route Service traffic to the egress proxy while default CLI behavior
        // stays loopback-only.
        env.push(json!({
            "name": "LATCHET_FORWARD_BIND",
            "valueFrom": {
                "fieldRef": {
                    "fieldPath": "status.podIP"
                }
            }
        }));
    }

    let container_ports: Vec<Value> = if plan.mode == ProxyMode::Egress {
        plan.ports
            .iter()
            .map(|p| {
                // Omit `name`: Kubernetes restricts containerPort.name to 15 chars
                // (IANA_SVC_NAME) whereas Service.spec.ports[].name allows 63 chars,
                // and both Endpoints and NetworkPolicy target the numeric port.
                json!({
                    "containerPort": p.proxy_listen_port,
                    "protocol": match p.proto {
                        Proto::Tcp => "TCP",
                        Proto::Udp => "UDP",
                    },
                })
            })
            .collect()
    } else {
        Vec::new()
    };

    let mut container = json!({
        "name": "latchet",
        "image": cfg.proxy_image,
        "imagePullPolicy": cfg.proxy_image_pull_policy,
        // Puts a failed proxy's last error in the Pod status, where the
        // operator can read it without access to logs.
        "terminationMessagePolicy": "FallbackToLogsOnError",
        "args": args,
        "livenessProbe": {
            "exec": {
                "command": [
                    "/usr/local/bin/latchet",
                    "--state-dir",
                    "/var/lib/latchet/node",
                    "status",
                    "--live"
                ]
            },
            "initialDelaySeconds": 5,
            "periodSeconds": 15,
            "timeoutSeconds": 5,
            "failureThreshold": 3
        },
        "readinessProbe": {
            "exec": {
                "command": [
                    "/usr/local/bin/latchet",
                    "--state-dir",
                    "/var/lib/latchet/node",
                    "status",
                    "--ready"
                ]
            },
            "initialDelaySeconds": 2,
            "periodSeconds": 5,
            "timeoutSeconds": 5,
            "failureThreshold": 3
        },
        "resources": {
            "requests": {
                "cpu": cfg.proxy_cpu_request,
                "memory": cfg.proxy_memory_request
            },
            "limits": {
                "memory": cfg.proxy_memory_limit
            }
        },
        "securityContext": {
            "allowPrivilegeEscalation": false,
            "readOnlyRootFilesystem": true,
            "capabilities": {
                "drop": ["ALL"]
            }
        },
        "volumeMounts": [
            {
                "name": "state",
                "mountPath": "/var/lib/latchet"
            },
            {
                "name": "join",
                "mountPath": "/etc/latchet-join",
                "readOnly": true
            },
            {
                "name": "config",
                "mountPath": "/etc/latchet",
                "readOnly": true
            }
        ]
    });

    if !env.is_empty() {
        container["env"] = Value::Array(env);
    }
    if !container_ports.is_empty() {
        container["ports"] = Value::Array(container_ports);
    }

    let selector_labels = json!({
        LABEL_MANAGED_BY: MANAGED_BY_VALUE,
        LABEL_PROXY: plan.proxy_name,
    });

    json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": names.deployment,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "proxy"),
        },
        "spec": {
            "replicas": 1,
            "strategy": {
                "type": "Recreate"
            },
            "selector": {
                "matchLabels": selector_labels
            },
            "template": {
                "metadata": {
                    "labels": common_labels(plan, "proxy"),
                },
                "spec": {
                    "serviceAccountName": names.deployment,
                    "automountServiceAccountToken": true,
                    "terminationGracePeriodSeconds": 30,
                    "securityContext": {
                        "runAsNonRoot": true,
                        "runAsUser": 10001,
                        "runAsGroup": 10001,
                        "fsGroup": 10001,
                        "fsGroupChangePolicy": "OnRootMismatch",
                        "seccompProfile": {
                            "type": "RuntimeDefault"
                        }
                    },
                    "containers": [container],
                    "volumes": [
                        {
                            "name": "state",
                            "emptyDir": {
                                "medium": "Memory"
                            }
                        },
                        {
                            "name": "join",
                            "secret": {
                                "secretName": join_secret_name,
                                "items": [
                                    {
                                        "key": join_secret_key,
                                        "path": join_secret_key
                                    }
                                ]
                            }
                        },
                        {
                            "name": "config",
                            "configMap": {
                                "name": names.config_map
                            }
                        }
                    ]
                }
            }
        }
    })
}

/// Builds the `NetworkPolicy` guarding one proxy pod in `proxy_namespace`.
///
/// * In `Expose` / `LoadBalancer` mode: denies all in-cluster ingress (the proxy
///   only dials outbound to the control plane, relays, and the target Service).
/// * In `Egress` mode: allows ingress ONLY from pods in the Service's namespace
///   (and matching `latchet.dev/allow-from` labels when configured) on ONLY the
///   declared proxy listen ports.
pub fn build_network_policy(cfg: &OperatorConfig, plan: &ServicePlan) -> Value {
    let names = ProxyResourceNames::for_proxy(&plan.proxy_name);
    let ingress = match plan.mode {
        ProxyMode::Expose | ProxyMode::LoadBalancer => Value::Array(Vec::new()),
        ProxyMode::Egress => {
            let mut peer = json!({
                "namespaceSelector": {
                    "matchLabels": {
                        "kubernetes.io/metadata.name": plan.namespace
                    }
                }
            });
            if !plan.allow_from_labels.is_empty() {
                peer["podSelector"] = json!({
                    "matchLabels": plan.allow_from_labels
                });
            }
            let ports: Vec<Value> = plan
                .ports
                .iter()
                .map(|p| {
                    json!({
                        "protocol": match p.proto {
                            Proto::Tcp => "TCP",
                            Proto::Udp => "UDP",
                        },
                        "port": p.proxy_listen_port
                    })
                })
                .collect();
            json!([
                {
                    "from": [peer],
                    "ports": ports
                }
            ])
        }
    };

    json!({
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": names.netpol,
            "namespace": cfg.proxy_namespace,
            "labels": common_labels(plan, "netpol"),
        },
        "spec": {
            "podSelector": {
                "matchLabels": {
                    LABEL_MANAGED_BY: MANAGED_BY_VALUE,
                    LABEL_PROXY: plan.proxy_name,
                }
            },
            "policyTypes": ["Ingress"],
            "ingress": ingress
        }
    })
}

/// Builds the `v1/Endpoints` resource in the Service's namespace pointing at the egress proxy pod.
pub fn build_egress_endpoints(plan: &ServicePlan, pod_ip: Option<&str>) -> Value {
    let subsets = match pod_ip {
        Some(ip) if !ip.is_empty() => {
            let ports: Vec<Value> = plan
                .ports
                .iter()
                .map(|p| {
                    let mut obj = Map::new();
                    if !p.name.is_empty() {
                        obj.insert("name".to_owned(), Value::String(p.name.clone()));
                    }
                    obj.insert(
                        "port".to_owned(),
                        Value::Number(serde_json::Number::from(p.proxy_listen_port)),
                    );
                    obj.insert(
                        "protocol".to_owned(),
                        Value::String(match p.proto {
                            Proto::Tcp => "TCP".to_owned(),
                            Proto::Udp => "UDP".to_owned(),
                        }),
                    );
                    Value::Object(obj)
                })
                .collect();
            json!([
                {
                    "addresses": [{ "ip": ip }],
                    "ports": ports
                }
            ])
        }
        _ => Value::Array(Vec::new()),
    };

    json!({
        "apiVersion": "v1",
        "kind": "Endpoints",
        "metadata": {
            "name": plan.name,
            "namespace": plan.namespace,
            "labels": common_labels(plan, "endpoints"),
        },
        "subsets": subsets
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{K8sService, ServiceDisposition};

    fn test_cfg() -> OperatorConfig {
        OperatorConfig {
            cluster_name: "lab".to_owned(),
            proxy_namespace: "latchet-system".to_owned(),
            watch_namespace: None,
            proxy_image: "ghcr.io/latchet-dev/latchet:0.2.0".to_owned(),
            proxy_image_pull_policy: "IfNotPresent".to_owned(),
            proxy_cpu_request: "25m".to_owned(),
            proxy_memory_request: "32Mi".to_owned(),
            proxy_memory_limit: "256Mi".to_owned(),
            resync_seconds: 30,
            manage_network_policies: true,
        }
    }

    #[test]
    fn expose_deployment_is_hardened_and_denies_all_ingress() {
        let svc = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "shop",
                "name": "web",
                "uid": "uid-1",
                "annotations": {"latchet.dev/expose": "true"}
            },
            "spec": {
                "clusterIP": "10.43.0.10",
                "ports": [{"name": "http", "port": 80, "protocol": "TCP"}]
            }
        }))
        .unwrap();
        let ServiceDisposition::Manage(plan) = svc.classify("lab") else {
            panic!("expected manage");
        };
        let cfg = test_cfg();
        let conf = render_node_conf(&plan);
        assert!(conf.contains("expose 80 --target web.shop.svc:80\n"));

        let dep = build_deployment(&cfg, &plan, "latchet-operator-join", "LATCHET_JOIN");
        assert_eq!(dep["spec"]["strategy"]["type"], "Recreate");
        assert_eq!(
            dep["spec"]["template"]["spec"]["securityContext"]["runAsNonRoot"],
            true
        );
        assert_eq!(
            dep["spec"]["template"]["spec"]["securityContext"]["runAsUser"],
            10001
        );
        let c = &dep["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(c["securityContext"]["allowPrivilegeEscalation"], false);
        assert_eq!(c["securityContext"]["readOnlyRootFilesystem"], true);
        assert_eq!(c["securityContext"]["capabilities"]["drop"], json!(["ALL"]));
        // Expose pods must NOT set LATCHET_FORWARD_BIND.
        assert!(c.get("env").is_none());

        let np = build_network_policy(&cfg, &plan);
        assert_eq!(np["spec"]["ingress"], json!([]));

        let role = build_status_role(&cfg, &plan);
        assert_eq!(role["rules"][0]["resources"], json!(["configmaps"]));
        assert_eq!(
            role["rules"][0]["resourceNames"],
            json!([format!("{}-status", plan.proxy_name)])
        );
    }

    #[test]
    fn egress_builds_pod_ip_bind_network_policy_and_endpoints() {
        let svc = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "app",
                "name": "private-api",
                "uid": "uid-2",
                "annotations": {
                    "latchet.dev/target": "backend:8080",
                    "latchet.dev/allow-from": "app=frontend"
                }
            },
            "spec": {
                "ports": [{"name": "http", "port": 80, "protocol": "TCP"}]
            }
        }))
        .unwrap();
        let ServiceDisposition::Manage(plan) = svc.classify("lab") else {
            panic!("expected manage");
        };
        let cfg = test_cfg();
        let conf = render_node_conf(&plan);
        assert!(conf.contains("forward 10080 backend:8080\n"));

        let dep = build_deployment(&cfg, &plan, "latchet-operator-join", "LATCHET_JOIN");
        let c = &dep["spec"]["template"]["spec"]["containers"][0];
        assert_eq!(c["env"][0]["name"], "LATCHET_FORWARD_BIND");
        assert_eq!(
            c["env"][0]["valueFrom"]["fieldRef"]["fieldPath"],
            "status.podIP"
        );

        let np = build_network_policy(&cfg, &plan);
        assert_eq!(
            np["spec"]["ingress"][0]["from"][0]["namespaceSelector"]["matchLabels"]
                ["kubernetes.io/metadata.name"],
            "app"
        );
        assert_eq!(
            np["spec"]["ingress"][0]["from"][0]["podSelector"]["matchLabels"]["app"],
            "frontend"
        );
        assert_eq!(np["spec"]["ingress"][0]["ports"][0]["port"], 10080);

        let ep = build_egress_endpoints(&plan, Some("10.42.0.9"));
        assert_eq!(ep["subsets"][0]["addresses"][0]["ip"], "10.42.0.9");
        assert_eq!(ep["subsets"][0]["ports"][0]["port"], 10080);

        // Long Service port names (> 15 chars) must be omitted from containerPort
        // (Kubernetes IANA_SVC_NAME cap) while still preserved in Endpoints.
        let long_port_svc = K8sService::from_json(&json!({
            "metadata": {
                "namespace": "app",
                "name": "pg-primary",
                "uid": "uid-3",
                "annotations": { "latchet.dev/target": "db:5432" }
            },
            "spec": {
                "ports": [{"name": "postgres-primary-tcp", "port": 5432, "protocol": "TCP"}]
            }
        }))
        .unwrap();
        let ServiceDisposition::Manage(long_plan) = long_port_svc.classify("lab") else {
            panic!("expected manage");
        };
        let long_dep = build_deployment(&cfg, &long_plan, "latchet-operator-join", "LATCHET_JOIN");
        let port_obj = &long_dep["spec"]["template"]["spec"]["containers"][0]["ports"][0];
        assert!(port_obj.get("name").is_none());
        assert_eq!(port_obj["containerPort"], 5432);
        let long_ep = build_egress_endpoints(&long_plan, Some("10.42.0.10"));
        assert_eq!(
            long_ep["subsets"][0]["ports"][0]["name"],
            "postgres-primary-tcp"
        );
    }
}
