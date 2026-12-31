#![no_main]

use latchet_k8s_operator::{config::OperatorConfig, webhook};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = webhook::framing(
        data,
        &["0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
    );
    let cfg = OperatorConfig {
        cluster_name: "lab".into(),
        proxy_namespace: "system".into(),
        watch_namespace: None,
        proxy_image: "proxy".into(),
        proxy_image_pull_policy: "Never".into(),
        proxy_cpu_request: "25m".into(),
        proxy_memory_request: "32Mi".into(),
        proxy_memory_limit: "256Mi".into(),
        resync_seconds: 30,
        manage_network_policies: true,
    };
    let _ = webhook::review(data, &cfg, "default");
});
