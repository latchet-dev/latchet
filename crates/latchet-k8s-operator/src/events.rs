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
    pub async fn check_pod(
        &self,
        api: &impl K8sApi,
        subject: Subject<'_>,
        pod: &Value,
        cloud_mode: bool,
    ) {
        let meta = &pod["metadata"];
        if !meta["deletionTimestamp"].is_null() {
            return;
        }
        let Some(status) = pod["status"]["containerStatuses"]
            .as_array()
            .and_then(|all| all.iter().find(|c| c["name"] == "latchet"))
            .filter(|c| c["ready"] != true)
        else {
            return;
        };
        let namespace = meta["namespace"].as_str().unwrap_or_default();
        let name = meta["name"].as_str().unwrap_or_default();
        let (secret, key) = join_secret(pod);
        let check = if cloud_mode {
            if secret.is_empty() {
                format!(
                    "Check the operator token in Secret {namespace}/latchet-operator-cloud-token."
                )
            } else {
                format!(
                    "Check the operator token in Secret {namespace}/latchet-operator-cloud-token, or delete Secret {namespace}/{secret} so the operator mints a fresh join key."
                )
            }
        } else {
            format!(
                "Check that Secret {namespace}/{secret} exists and its {key} is a valid join key."
            )
        };

        // The last lines of a failed proxy's log, copied into the Pod status.
        let failure = ["state", "lastState"]
            .iter()
            .filter_map(|s| status[s]["terminated"]["message"].as_str())
            .find_map(|log| {
                let line = |prefix| log.lines().rev().find_map(|l| l.strip_prefix(prefix));
                Some((line("error: ")?, line("code: ")?))
            });
        if let Some((error, code)) = failure {
            let key_refused = code.contains("join")
                || code.contains("token")
                || code.contains("revoked")
                || code.contains("expired");
            let advice = if key_refused {
                check
            } else {
                format!("Run kubectl -n {namespace} logs {name} --previous for details.")
            };
            let message = format!(
                "The proxy for {} {}/{} stopped: {error} ({code}) {advice}",
                subject.kind, subject.namespace, subject.name
            );
            self.warn(api, subject, "ProxyFailed", &message).await;
            return;
        }

        let waiting = &status["state"]["waiting"];
        let why = match waiting["reason"].as_str() {
            Some("CreateContainerConfigError") => {
                waiting["message"].as_str().unwrap_or("configuration error")
            }
            Some("ContainerCreating") => {
                let uid = meta["uid"].as_str().unwrap_or(name).to_owned();
                let since = {
                    let mut seen = self.seen();
                    let entry = seen.waiting.entry(uid).or_insert((Instant::now(), true));
                    entry.1 = true;
                    entry.0
                };
                if since.elapsed() < START_GRACE {
                    return;
                }
                "it has been waiting for more than a minute"
            }
            _ => return,
        };
        let message = format!(
            "Proxy Pod {namespace}/{name} for {} {}/{} cannot start: {why}. {check}",
            subject.kind, subject.namespace, subject.name
        );
        self.warn(api, subject, "ProxyNotStarting", &message).await;
    }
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
        reporter.check_pod(&api, SUBJECT, &rejected, false).await;
        let router = json!({"metadata":{"namespace":"sys","name":"r","uid":"r1"},
            "spec":{"containers":[{"env":[{"name":"LATCHET_JOIN","valueFrom":{"secretKeyRef":{"name":"keys","key":"K"}}}]}]},
            "status":{"containerStatuses":[{"name":"latchet","ready":false,
            "state":{"waiting":{"reason":"CreateContainerConfigError","message":"secret \"keys\" not found"}}}]}});
        let other = Subject {
            uid: "uid-2",
            ..SUBJECT
        };
        reporter.check_pod(&api, other, &router, false).await;
        let events = api.0.lock().unwrap();
        let text: Vec<_> = events
            .iter()
            .map(|e| e["message"].as_str().unwrap())
            .collect();
        assert!(
            text[0].contains("invalid_join_token")
                && text[0].contains(
                    "Check that Secret sys/keys exists and its LATCHET_JOIN is a valid join key."
                )
                && !text[0].contains("latchet-operator-cloud-token"),
            "{text:?}"
        );
        assert!(
            text[1].contains("secret \"keys\" not found")
                && text[1]
                    .contains("Check that Secret sys/keys exists and its K is a valid join key.")
                && !text[1].contains("latchet-operator-cloud-token"),
            "{text:?}"
        );
    }

    #[tokio::test]
    async fn cloud_mode_pod_failures_point_to_operator_token_secret() {
        let api = Events::default();
        let reporter = Reporter::default();
        let spec = json!({"volumes":[{"name":"join","secret":{"secretName":"latchet-svc-minted-join","items":[{"key":"LATCHET_JOIN"}]}}]});
        for (idx, code) in [
            "invalid_join_key",
            "token_invalid",
            "key_revoked",
            "credential_expired",
        ]
        .iter()
        .enumerate()
        {
            let pod = json!({"metadata":{"namespace":"latchet-system","name":"p","uid":format!("p{idx}")},"spec":spec,
                "status":{"containerStatuses":[{"name":"latchet","ready":false,
                "state":{"waiting":{"reason":"CrashLoopBackOff"}},
                "lastState":{"terminated":{"message":format!("error: Refused.\ncode: {code}\n")}}}]}});
            let subject = Subject {
                uid: &format!("uid-{idx}"),
                ..SUBJECT
            };
            reporter.check_pod(&api, subject, &pod, true).await;
        }
        let non_cred = json!({"metadata":{"namespace":"latchet-system","name":"p-net","uid":"p-net"},"spec":spec,
            "status":{"containerStatuses":[{"name":"latchet","ready":false,
            "state":{"waiting":{"reason":"CrashLoopBackOff"}},
            "lastState":{"terminated":{"message":"error: Dial failed.\ncode: network_unreachable\n"}}}]}});
        reporter
            .check_pod(
                &api,
                Subject {
                    uid: "uid-net",
                    ..SUBJECT
                },
                &non_cred,
                true,
            )
            .await;

        let waiting = json!({"metadata":{"namespace":"latchet-system","name":"p-wait","uid":"p-wait"},"spec":spec,
            "status":{"containerStatuses":[{"name":"latchet","ready":false,
            "state":{"waiting":{"reason":"CreateContainerConfigError","message":"secret \"latchet-svc-minted-join\" not found"}}}]}});
        reporter
            .check_pod(
                &api,
                Subject {
                    uid: "uid-wait",
                    ..SUBJECT
                },
                &waiting,
                true,
            )
            .await;

        let events = api.0.lock().unwrap();
        assert_eq!(events.len(), 6);
        for (idx, code) in [
            "invalid_join_key",
            "token_invalid",
            "key_revoked",
            "credential_expired",
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(events[idx]["reason"], "ProxyFailed");
            let msg = events[idx]["message"].as_str().unwrap();
            assert!(
                msg.contains(code)
                    && msg.contains("latchet-system/latchet-operator-cloud-token")
                    && msg.contains("delete Secret latchet-system/latchet-svc-minted-join"),
                "{msg}"
            );
        }
        assert_eq!(events[4]["reason"], "ProxyFailed");
        let net_msg = events[4]["message"].as_str().unwrap();
        assert!(
            net_msg.contains("network_unreachable")
                && net_msg.contains("kubectl -n latchet-system logs p-net --previous")
                && !net_msg.contains("latchet-operator-cloud-token"),
            "{net_msg}"
        );
        assert_eq!(events[5]["reason"], "ProxyNotStarting");
        let wait_msg = events[5]["message"].as_str().unwrap();
        assert!(
            wait_msg.contains("latchet-system/latchet-operator-cloud-token")
                && wait_msg.contains("delete Secret latchet-system/latchet-svc-minted-join"),
            "{wait_msg}"
        );
    }
}
