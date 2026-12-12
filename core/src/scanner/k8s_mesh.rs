//! Kubernetes Service Mesh & Ingress Post-Quantum Auto-Remediation
//!
//! Generates enterprise-ready cloud-native configurations (Istio EnvoyFilter,
//! Traefik TLSOption, NGINX Ingress annotations, and Kubernetes Gateway API)
//! to inject hybrid X25519MLKEM768 key exchanges with zero downtime.

use serde::{Serialize, Deserialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum K8sIngressPlatform {
    IstioEnvoyFilter,
    TraefikTLSOption,
    NginxIngress,
    GatewayApi,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sMeshConfig {
    pub platform: K8sIngressPlatform,
    pub namespace: String,
    pub name: String,
    pub workload_selector: String,
    pub hybrid_group: String,
    pub min_tls_version: String,
}

impl Default for K8sMeshConfig {
    fn default() -> Self {
        Self {
            platform: K8sIngressPlatform::IstioEnvoyFilter,
            namespace: "istio-system".to_string(),
            name: "pqc-hybrid-tls-enforce".to_string(),
            workload_selector: "istio=ingressgateway".to_string(),
            hybrid_group: "X25519MLKEM768".to_string(),
            min_tls_version: "TLSv1_3".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K8sMeshRemediation {
    pub platform: K8sIngressPlatform,
    pub manifest_yaml: String,
    pub summary: String,
    pub apply_command: String,
    pub rollback_command: String,
    pub verification_probe_command: String,
}

pub struct K8sMeshEngine;

impl K8sMeshEngine {
    fn sanitize_dns_label(raw: &str, fallback: &str) -> String {
        let cleaned: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '-' })
            .collect();
        let trimmed = cleaned.trim_matches('-');
        let slice = if trimmed.len() > 63 { &trimmed[..63] } else { trimmed };
        let final_str = slice.trim_matches('-');
        if final_str.is_empty() {
            fallback.to_string()
        } else {
            final_str.to_string()
        }
    }

    fn sanitize_group_name(raw: &str) -> String {
        let cleaned: String = raw
            .trim()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | ':'))
            .take(64)
            .collect();
        if cleaned.is_empty() {
            "X25519MLKEM768".to_string()
        } else {
            cleaned
        }
    }

    fn parse_workload_selector_yaml(raw: &str) -> String {
        let mut lines = Vec::new();
        for pair in raw.split(',') {
            if let Some((k, v)) = pair.split_once('=') {
                let sk: String = k.trim().chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/')).take(63).collect();
                let sv: String = v.trim().chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')).take(63).collect();
                if !sk.is_empty() && !sv.is_empty() {
                    lines.push(format!("      {}: \"{}\"", sk, sv));
                }
            }
        }
        if lines.is_empty() {
            "      istio: \"ingressgateway\"".to_string()
        } else {
            lines.join("\n")
        }
    }

    fn resolve_tls_versions(raw: &str) -> (&'static str, &'static str, &'static str, &'static str) {
        let low = raw.trim().to_ascii_lowercase();
        if low.contains("1.2") || low.contains("1_2") {
            ("TLSv1_2", "VersionTLS12", "TLSv1.2 TLSv1.3", "1.2")
        } else {
            ("TLSv1_3", "VersionTLS13", "TLSv1.3", "1.3")
        }
    }

    /// Generates production-grade Kubernetes manifest for the selected platform
    pub fn generate(config: &K8sMeshConfig) -> K8sMeshRemediation {
        match config.platform {
            K8sIngressPlatform::IstioEnvoyFilter => Self::generate_istio(config),
            K8sIngressPlatform::TraefikTLSOption => Self::generate_traefik(config),
            K8sIngressPlatform::NginxIngress => Self::generate_nginx(config),
            K8sIngressPlatform::GatewayApi => Self::generate_gateway_api(config),
        }
    }

    fn generate_istio(config: &K8sMeshConfig) -> K8sMeshRemediation {
        let safe_name = Self::sanitize_dns_label(&config.name, "pqc-hybrid-tls-enforce");
        let safe_ns = Self::sanitize_dns_label(&config.namespace, "istio-system");
        let safe_group = Self::sanitize_group_name(&config.hybrid_group);
        let selector_yaml = Self::parse_workload_selector_yaml(&config.workload_selector);
        let (envoy_tls, _, _, _) = Self::resolve_tls_versions(&config.min_tls_version);

        let yaml = format!(
r#"apiVersion: networking.istio.io/v1alpha3
kind: EnvoyFilter
metadata:
  name: {}
  namespace: {}
  labels:
    app.kubernetes.io/managed-by: pqcanary
    security.pqcanary.iqumnov.com/quantum-ready: "true"
spec:
  workloadSelector:
    labels:
{}
  configPatches:
    - applyTo: FILTER_CHAIN
      match:
        context: GATEWAY
        listener:
          portNumber: 443
          filterChain:
            filter:
              name: "envoy.filters.network.http_connection_manager"
      patch:
        operation: MERGE
        value:
          transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: {}
                  ecdh_curves:
                    - {}
                    - X25519
                    - P-256
                  cipher_suites:
                    - TLS_AES_256_GCM_SHA384
                    - TLS_CHACHA20_POLY1305_SHA256
                    - TLS_AES_128_GCM_SHA256
"#,
            safe_name, safe_ns, selector_yaml, envoy_tls, safe_group
        );

        K8sMeshRemediation {
            platform: K8sIngressPlatform::IstioEnvoyFilter,
            manifest_yaml: yaml,
            summary: format!("Istio EnvoyFilter injecting {} and {} downstream parameters.", safe_group, envoy_tls),
            apply_command: format!("kubectl apply -f istio-pqc-filter.yaml -n {}", safe_ns),
            rollback_command: format!("kubectl delete envoyfilter {} -n {}", safe_name, safe_ns),
            verification_probe_command: "pqcanary probe-tls <ingress-ip>:443".to_string(),
        }
    }

    fn generate_traefik(config: &K8sMeshConfig) -> K8sMeshRemediation {
        let safe_name = Self::sanitize_dns_label(&config.name, "pqc-hybrid-tls-enforce");
        let safe_ns = Self::sanitize_dns_label(&config.namespace, "traefik");
        let safe_group = Self::sanitize_group_name(&config.hybrid_group);
        let (_, traefik_tls, _, _) = Self::resolve_tls_versions(&config.min_tls_version);

        let yaml = format!(
r#"apiVersion: traefik.io/v1alpha1
kind: TLSOption
metadata:
  name: {}
  namespace: {}
  labels:
    app.kubernetes.io/managed-by: pqcanary
spec:
  minVersion: {}
  curvePreferences:
    - {}
    - X25519
    - CurveP256
  cipherSuites:
    - TLS_AES_256_GCM_SHA384
    - TLS_CHACHA20_POLY1305_SHA256
  preferServerCipherSuites: true
"#,
            safe_name, safe_ns, traefik_tls, safe_group
        );

        K8sMeshRemediation {
            platform: K8sIngressPlatform::TraefikTLSOption,
            manifest_yaml: yaml,
            summary: format!("Traefik TLSOption resource prioritizing {} curve negotiation ({}).", safe_group, traefik_tls),
            apply_command: format!("kubectl apply -f traefik-pqc-tls.yaml -n {}", safe_ns),
            rollback_command: format!("kubectl delete tlsoption {} -n {}", safe_name, safe_ns),
            verification_probe_command: "pqcanary probe-tls <ingress-ip>:443".to_string(),
        }
    }

    fn generate_nginx(config: &K8sMeshConfig) -> K8sMeshRemediation {
        let safe_name = Self::sanitize_dns_label(&config.name, "pqc-hybrid-tls-enforce");
        let safe_ns = Self::sanitize_dns_label(&config.namespace, "default");
        let safe_group = Self::sanitize_group_name(&config.hybrid_group);
        let (_, _, nginx_tls, _) = Self::resolve_tls_versions(&config.min_tls_version);

        let yaml = format!(
r#"apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: {}
  namespace: {}
  annotations:
    nginx.ingress.kubernetes.io/ssl-protocols: "{}"
    nginx.ingress.kubernetes.io/ssl-ecdh-curve: "{}:X25519:secp256r1"
    nginx.ingress.kubernetes.io/ssl-ciphers: "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256"
    nginx.ingress.kubernetes.io/ssl-prefer-server-ciphers: "true"
spec:
  ingressClassName: nginx
  rules:
    - host: api.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: app-service
                port:
                  number: 80
"#,
            safe_name, safe_ns, nginx_tls, safe_group
        );

        K8sMeshRemediation {
            platform: K8sIngressPlatform::NginxIngress,
            manifest_yaml: yaml,
            summary: format!("NGINX Ingress annotations enforcing {} with {} strict ciphers.", safe_group, nginx_tls),
            apply_command: format!("kubectl apply -f nginx-pqc-ingress.yaml -n {}", safe_ns),
            rollback_command: format!("kubectl delete ingress {} -n {}", safe_name, safe_ns),
            verification_probe_command: "pqcanary probe-tls api.example.com:443".to_string(),
        }
    }

    fn generate_gateway_api(config: &K8sMeshConfig) -> K8sMeshRemediation {
        let safe_name = Self::sanitize_dns_label(&config.name, "pqc-hybrid-tls-enforce");
        let safe_ns = Self::sanitize_dns_label(&config.namespace, "default");
        let safe_group = Self::sanitize_group_name(&config.hybrid_group);
        let (_, _, _, gw_tls) = Self::resolve_tls_versions(&config.min_tls_version);

        let yaml = format!(
r#"apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: {}
  namespace: {}
  labels:
    security.pqcanary.iqumnov.com/quantum-ready: "true"
spec:
  gatewayClassName: istio
  listeners:
    - name: https
      protocol: HTTPS
      port: 443
      tls:
        mode: Terminate
        certificateRefs:
          - name: default-cert
        options:
          tls.minVersion: "{}"
          tls.curves: "{},X25519"
"#,
            safe_name, safe_ns, gw_tls, safe_group
        );

        K8sMeshRemediation {
            platform: K8sIngressPlatform::GatewayApi,
            manifest_yaml: yaml,
            summary: format!("Kubernetes Gateway API v1 manifest configuring {} listener curves (TLS {}).", safe_group, gw_tls),
            apply_command: format!("kubectl apply -f gateway-pqc.yaml -n {}", safe_ns),
            rollback_command: format!("kubectl delete gateway {} -n {}", safe_name, safe_ns),
            verification_probe_command: "pqcanary probe-tls <gateway-ip>:443".to_string(),
        }
    }

    pub fn format_markdown(rem: &K8sMeshRemediation) -> String {
        let mut out = String::new();
        out.push_str("# Kubernetes Post-Quantum Ingress Auto-Remediation\n\n");
        out.push_str(&format!("* **Target Platform:** {:?}\n", rem.platform));
        out.push_str(&format!("* **Summary:** {}\n\n", rem.summary));
        out.push_str("### Generated Manifest\n\n```yaml\n");
        out.push_str(&rem.manifest_yaml);
        out.push_str("```\n\n");
        out.push_str("### Deployment Instructions\n\n");
        out.push_str(&format!("1. **Apply Manifest:**\n   ```bash\n   {}\n   ```\n\n", rem.apply_command));
        out.push_str(&format!("2. **Verify Wire Negotiation:**\n   ```bash\n   {}\n   ```\n\n", rem.verification_probe_command));
        out.push_str(&format!("3. **Instant Rollback (If needed):**\n   ```bash\n   {}\n   ```\n", rem.rollback_command));
        out
    }
}
