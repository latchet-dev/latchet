//! Warning Events for problems a user has to fix, so they show on the object
//! the user wrote. A reconcile pass runs every few seconds, so each problem is
//! logged and recorded only when its message changes.
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use crate::k8s::K8sApi;

// Kubernetes drops Events after an hour; an unfixed problem must stay visible.
const REPEAT: Duration = Duration::from_secs(30 * 60);
// Image pulls and volume mounts normally finish well within this.
const START_GRACE: Duration = Duration::from_secs(60);
const MAX_MESSAGE: usize = 1024;

/// The object a problem belongs to.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    pub api_version: &'a str,
    pub kind: &'a str,
    pub namespace: &'a str,
    pub name: &'a str,
    pub uid: &'a str,
}

// One (object UID, reason). A crashing proxy can alternate between errors, so
// every message is remembered until the problem is gone.
#[derive(Default)]
struct Problem {
    messages: BTreeMap<String, Instant>,
    found: bool,
}

#[derive(Default)]
struct Seen {
    problems: BTreeMap<(String, String), Problem>,
    // Pod UID to (first seen waiting, seen in this pass).
    waiting: BTreeMap<String, (Instant, bool)>,
}

/// Remembers what was already reported.
#[derive(Default)]
pub struct Reporter {
    seen: Mutex<Seen>,
}

impl Reporter {
    fn seen(&self) -> std::sync::MutexGuard<'_, Seen> {
        self.seen.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Starts a pass over every object.
    pub fn begin_pass(&self) {
        let mut seen = self.seen();
        seen.problems.values_mut().for_each(|v| v.found = false);
        seen.waiting.values_mut().for_each(|v| v.1 = false);
    }

    /// Forgets problems the completed pass no longer found.
    pub fn end_pass(&self) {
        let mut seen = self.seen();
        seen.problems.retain(|_, v| v.found);
        seen.waiting.retain(|_, v| v.1);
    }

    /// Records a Warning Event on `subject` unless the same one is recent.
    pub async fn warn(&self, api: &impl K8sApi, subject: Subject<'_>, reason: &str, message: &str) {
        let message: String = message.chars().take(MAX_MESSAGE).collect();
        {
            let mut seen = self.seen();
            let id = if subject.uid.is_empty() {
                format!("{}/{}/{}", subject.kind, subject.namespace, subject.name)
            } else {
                subject.uid.to_owned()
            };
            let key = (id, reason.to_owned());
            let problem = seen.problems.entry(key).or_default();
            problem.found = true;
            if problem
                .messages
                .get(&message)
                .is_some_and(|at| at.elapsed() < REPEAT)
            {
                return;
            }
            problem.messages.retain(|_, at| at.elapsed() < REPEAT);
            problem.messages.insert(message.clone(), Instant::now());
        }
        tracing::warn!(reason, "{message}");
        let now = SystemTime::now();
        let stamp = timestamp(now);
        let nanos = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        // Event names only need to be unique; object names may use all 253 bytes.
        let prefix: String = subject.name.chars().take(200).collect();
        let mut involved = json!({
            "apiVersion": subject.api_version,
            "kind": subject.kind,
            "namespace": subject.namespace,
            "name": subject.name,
        });
        if !subject.uid.is_empty() {
            involved["uid"] = json!(subject.uid);
        }
        let event = json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": format!("{prefix}.{nanos:x}"), "namespace": subject.namespace},
            "involvedObject": involved,
            "reason": reason,
            "type": "Warning",
            "message": message,
            "source": {"component": "latchet-operator"},
            "firstTimestamp": stamp,
            "lastTimestamp": stamp,
            "count": 1,
        });
        let path = format!("/api/v1/namespaces/{}/events", subject.namespace);
        match api
            .request("POST", &path, Some("application/json"), Some(&event))
            .await
        {
            Ok(resp) if (200..300).contains(&resp.status) => {}
            Ok(resp) => tracing::warn!(status = resp.status, "Could not record an Event."),
            Err(error) => tracing::warn!(%error, "Could not record an Event."),
        }
    }

    /// Reports why a proxy or router Pod of `subject` is not running.
    pub async fn check_pod(&self, api: &impl K8sApi, subject: Subject<'_>, pod: &Value) {
        let Some(failure) = inspect_latchet_pod(pod) else {
            return;
        };
        let meta = &pod["metadata"];
        let ns = meta["namespace"].as_str().unwrap_or_default();
        let name = meta["name"].as_str().unwrap_or_default();
        let (secret, key) = join_secret(pod);
        let (kind, s_ns, s_name) = (subject.kind, subject.namespace, subject.name);
        let check =
            format!("Check that Secret {ns}/{secret} exists and its {key} is a valid join key.");
        let why = match failure {
            PodFailure::Terminated {
                error,
                code,
                key_refused,
            } => {
                let advice = if key_refused {
                    check
                } else {
                    format!("Run kubectl -n {ns} logs {name} --previous for details.")
                };
                let msg = format!(
                    "The proxy for {kind} {s_ns}/{s_name} stopped: {error} ({code}) {advice}"
                );
                self.warn(api, subject, "ProxyFailed", &msg).await;
                return;
            }
            PodFailure::ConfigError { message } => message,
            PodFailure::ContainerCreating => {
                let uid = meta["uid"].as_str().unwrap_or(name).to_owned();
                let mut seen = self.seen();
                let entry = seen.waiting.entry(uid).or_insert((Instant::now(), true));
                entry.1 = true;
                if entry.0.elapsed() < START_GRACE {
                    return;
                }
                "it has been waiting for more than a minute"
            }
        };
        let msg = format!(
            "Proxy Pod {ns}/{name} for {kind} {s_ns}/{s_name} cannot start: {why}. {check}"
        );
        self.warn(api, subject, "ProxyNotStarting", &msg).await;
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PodFailure<'a> {
    Terminated {
        error: &'a str,
        code: &'a str,
        key_refused: bool,
    },
    ConfigError {
        message: &'a str,
    },
    ContainerCreating,
}

fn is_key_refused_code(c: &str) -> bool {
    c.contains("join") || c.contains("token") || c.contains("revoked") || c.contains("expired")
}

/// Inspects an unready `latchet` container's Pod status for a reportable failure.
pub(crate) fn inspect_latchet_pod(pod: &Value) -> Option<PodFailure<'_>> {
    let status = pod["metadata"]["deletionTimestamp"]
        .is_null()
        .then(|| pod["status"]["containerStatuses"].as_array())??
        .iter()
        .find(|c| c["name"] == "latchet" && c["ready"] != true)?;
    let w = &status["state"]["waiting"];
    ["state", "lastState"]
        .into_iter()
        .filter_map(|s| status[s]["terminated"]["message"].as_str())
        .find_map(|log| {
            let line = |p| log.lines().rev().find_map(|l| l.strip_prefix(p));
            let (error, code) = (line("error: ")?, line("code: ")?);
            Some(PodFailure::Terminated {
                error,
                code,
                key_refused: is_key_refused_code(code),
            })
        })
        .or_else(|| match w["reason"].as_str() {
            Some("CreateContainerConfigError") => Some(PodFailure::ConfigError {
                message: w["message"].as_str().unwrap_or("configuration error"),
            }),
            Some("ContainerCreating") => Some(PodFailure::ContainerCreating),
            _ => None,
        })
}

/// The Secret and key a proxy Pod reads its join key from.
fn join_secret(pod: &Value) -> (&str, &str) {
    let spec = &pod["spec"];
    let volume = spec["volumes"]
        .as_array()
        .and_then(|all| all.iter().find(|v| v["name"] == "join"))
        .map(|v| &v["secret"]);
    if let Some(secret) = volume {
        return (
            secret["secretName"].as_str().unwrap_or_default(),
            secret["items"][0]["key"].as_str().unwrap_or_default(),
        );
    }
    let container = spec["containers"]
        .as_array()
        .and_then(|all| {
            all.iter()
                .find(|c| c["name"] == "latchet")
                .or_else(|| all.first())
        })
        .unwrap_or(&Value::Null);
    let env = container["env"]
        .as_array()
        .and_then(|all| all.iter().find(|e| e["name"] == "LATCHET_JOIN"));
    let reference = env.map(|e| &e["valueFrom"]["secretKeyRef"]);
    (
        reference
            .and_then(|r| r["name"].as_str())
            .unwrap_or_default(),
        reference
            .and_then(|r| r["key"].as_str())
            .unwrap_or_default(),
    )
}

/// RFC 3339 in UTC, the form Kubernetes expects in Events.
pub fn timestamp(at: SystemTime) -> String {
    let at = time::OffsetDateTime::from(at);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credentials::BoxFuture;
    use crate::k8s::ApiResponse;

    #[derive(Default)]
    struct Events(Mutex<Vec<Value>>);

    impl K8sApi for Events {
        fn request<'a>(
            &'a self,
            _method: &'a str,
            _path: &'a str,
            _content_type: Option<&'a str>,
            body: Option<&'a Value>,
        ) -> BoxFuture<'a, Result<ApiResponse, String>> {
            self.0.lock().unwrap().extend(body.cloned());
            Box::pin(async {
                Ok(ApiResponse {
                    status: 201,
                    body: Value::Null,
                })
            })
        }
    }

    const SUBJECT: Subject<'static> = Subject {
        api_version: "v1",
        kind: "Service",
        namespace: "default",
        name: "web",
        uid: "uid-1",
    };

    #[tokio::test]
    async fn repeats_only_when_the_problem_changes_or_returns() {
        let api = Events::default();
        let reporter = Reporter::default();
        for message in ["bad 9", "bad 9", "bad 10", "bad 9", "bad 10"] {
            reporter.begin_pass();
            reporter.warn(&api, SUBJECT, "Invalid", message).await;
            reporter.end_pass();
        }
        assert_eq!(api.0.lock().unwrap().len(), 2);
        // Fixed, then broken again.
        reporter.begin_pass();
        reporter.end_pass();
        reporter.begin_pass();
        reporter.warn(&api, SUBJECT, "Invalid", "bad 10").await;
        let events = api.0.lock().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["involvedObject"]["name"], "web");
        assert!(events[0]["lastTimestamp"].as_str().unwrap().ends_with('Z'));
        assert_eq!(timestamp(SystemTime::UNIX_EPOCH), "1970-01-01T00:00:00Z");
    }

    #[tokio::test]
    async fn explains_a_rejected_or_missing_join_key() {
        let api = Events::default();
        let reporter = Reporter::default();
        let spec = json!({"volumes":[{"name":"join","secret":{"secretName":"keys","items":[{"key":"LATCHET_JOIN"}]}}]});
        let rejected = json!({"metadata":{"namespace":"sys","name":"p","uid":"p1"},"spec":spec,
            "status":{"containerStatuses":[{"name":"latchet","ready":false,
            "state":{"waiting":{"reason":"CrashLoopBackOff"}},
            "lastState":{"terminated":{"message":"error: The join key is not valid.\nhint: x\ncode: invalid_join_token\n"}}}]}});
        reporter.check_pod(&api, SUBJECT, &rejected).await;
        let router = json!({"metadata":{"namespace":"sys","name":"r","uid":"r1"},
            "spec":{"containers":[{"env":[{"name":"LATCHET_JOIN","valueFrom":{"secretKeyRef":{"name":"keys","key":"K"}}}]}]},
            "status":{"containerStatuses":[{"name":"latchet","ready":false,
            "state":{"waiting":{"reason":"CreateContainerConfigError","message":"secret \"keys\" not found"}}}]}});
        let other = Subject {
            uid: "uid-2",
            ..SUBJECT
        };
        reporter.check_pod(&api, other, &router).await;
        let events = api.0.lock().unwrap();
        let text: Vec<_> = events
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        assert!(
            text[0].contains("invalid_join_token") && text[0].contains("sys/keys"),
            "{text:?}"
        );
        assert!(
            text[1].contains("secret \"keys\" not found") && text[1].contains("sys/keys"),
            "{text:?}"
        );
    }

    #[test]
    fn inspects_latchet_pod_failures() {
        let deleting = json!({
            "metadata": {"deletionTimestamp": "2027-01-01T00:00:00Z"},
            "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                "state": {"waiting": {"reason": "ContainerCreating"}}}]}
        });
        assert_eq!(inspect_latchet_pod(&deleting), None);

        let ready = json!({
            "metadata": {},
            "status": {"containerStatuses": [{"name": "latchet", "ready": true,
                "lastState": {"terminated": {"message": "error: old\ncode: revoked_key\n"}}}]}
        });
        assert_eq!(inspect_latchet_pod(&ready), None);

        let terminated = json!({
            "metadata": {},
            "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                "state": {"terminated": {
                    "message": "error: first\ncode: other\nerror: latest failure\ncode: token_expired\n"
                }}}]}
        });
        assert_eq!(
            inspect_latchet_pod(&terminated),
            Some(PodFailure::Terminated {
                error: "latest failure",
                code: "token_expired",
                key_refused: true,
            })
        );

        let non_cred = json!({
            "metadata": {},
            "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                "lastState": {"terminated": {
                    "message": "error: dial failed\ncode: connection_refused\n"
                }}}]}
        });
        assert_eq!(
            inspect_latchet_pod(&non_cred),
            Some(PodFailure::Terminated {
                error: "dial failed",
                code: "connection_refused",
                key_refused: false,
            })
        );

        let config_default = json!({
            "metadata": {},
            "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                "state": {"waiting": {"reason": "CreateContainerConfigError"}}}]}
        });
        assert_eq!(
            inspect_latchet_pod(&config_default),
            Some(PodFailure::ConfigError {
                message: "configuration error",
            })
        );

        let creating = json!({
            "metadata": {},
            "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                "state": {"waiting": {"reason": "ContainerCreating"}}}]}
        });
        assert_eq!(
            inspect_latchet_pod(&creating),
            Some(PodFailure::ContainerCreating)
        );

        let other_waiting = json!({
            "metadata": {},
            "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                "state": {"waiting": {"reason": "ImagePullBackOff"}}}]}
        });
        assert_eq!(inspect_latchet_pod(&other_waiting), None);
    }

    #[tokio::test]
    async fn emits_secret_guidance_for_token_revoked_and_expired_codes() {
        let api = Events::default();
        let reporter = Reporter::default();
        let spec = json!({
            "volumes": [{"name": "join", "secret": {"secretName": "keys", "items": [{"key": "LATCHET_JOIN"}]}}]
        });

        for (i, code) in ["bad_token", "key_revoked", "credential_expired"]
            .iter()
            .enumerate()
        {
            let pod = json!({
                "metadata": {"namespace": "sys", "name": format!("p-{i}"), "uid": format!("p-{i}")},
                "spec": spec,
                "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                    "lastState": {"terminated": {
                        "message": format!("error: rejected\ncode: {code}\n")
                    }}}]}
            });
            let subject = Subject {
                uid: if i == 0 {
                    "u-token"
                } else if i == 1 {
                    "u-revoked"
                } else {
                    "u-expired"
                },
                ..SUBJECT
            };
            reporter.check_pod(&api, subject, &pod).await;
        }

        let generic = json!({
            "metadata": {"namespace": "sys", "name": "p-net", "uid": "p-net"},
            "spec": spec,
            "status": {"containerStatuses": [{"name": "latchet", "ready": false,
                "lastState": {"terminated": {
                    "message": "error: dial timeout\ncode: network_unreachable\n"
                }}}]}
        });
        reporter
            .check_pod(
                &api,
                Subject {
                    uid: "u-net",
                    ..SUBJECT
                },
                &generic,
            )
            .await;

        let events = api.0.lock().unwrap();
        assert_eq!(events.len(), 4);
        for (idx, code) in ["bad_token", "key_revoked", "credential_expired"]
            .iter()
            .enumerate()
        {
            assert_eq!(events[idx]["reason"], "ProxyFailed");
            let msg = events[idx]["message"].as_str().unwrap();
            assert!(
                msg.contains(code)
                    && msg.contains("Secret sys/keys")
                    && msg.contains("LATCHET_JOIN"),
                "{msg}"
            );
        }
        let net_msg = events[3]["message"].as_str().unwrap();
        assert!(
            net_msg.contains("network_unreachable")
                && net_msg.contains("kubectl -n sys logs p-net --previous"),
            "{net_msg}"
        );
    }
}
